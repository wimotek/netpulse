package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

func sha256HexStr(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func hmacSHA256Bytes(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsPercentEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}

func awsEC2Request(ctx context.Context, region, accessKeyID, secretKey string, params map[string]string) (string, error) {
	cleanRegion := strings.ToLower(strings.TrimSpace(region))
	if !awsRegionRegex.MatchString(cleanRegion) {
		return "", fmt.Errorf("Invalid AWS region: %s", region)
	}
	if accessKeyID == "" || secretKey == "" {
		return "", errors.New("AWS Access Key ID / Secret Access Key 未配置")
	}

	host := fmt.Sprintf("ec2.%s.amazonaws.com", cleanRegion)
	allParams := make(map[string]string, len(params)+1)
	allParams["Version"] = "2016-11-15"
	for k, v := range params {
		allParams[k] = v
	}

	keys := make([]string, 0, len(allParams))
	for k := range allParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, awsPercentEncode(k)+"="+awsPercentEncode(allParams[k]))
	}
	body := strings.Join(parts, "&")

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	service := "ec2"
	contentType := "application/x-www-form-urlencoded; charset=utf-8"

	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\n", contentType, host, amzDate)
	signedHeaders := "content-type;host;x-amz-date"
	canonicalRequest := strings.Join([]string{"POST", "/", "", canonicalHeaders, signedHeaders, sha256HexStr(body)}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, cleanRegion, service)
	stringToSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, credentialScope, sha256HexStr(canonicalRequest)}, "\n")

	kDate := hmacSHA256Bytes([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256Bytes(kDate, cleanRegion)
	kService := hmacSHA256Bytes(kRegion, service)
	kSigning := hmacSHA256Bytes(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256Bytes(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", accessKeyID, credentialScope, signedHeaders, sig)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Host = host
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", authHeader)

	resp, err := multiCloudHTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	xmlStr := string(raw)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := extractXMLTag(xmlStr, "Message")
		if msg == "" {
			msg = extractXMLTag(xmlStr, "Code")
		}
		if msg == "" {
			msg = fmt.Sprintf("AWS HTTP %d", resp.StatusCode)
		}
		return xmlStr, errors.New(msg)
	}
	return xmlStr, nil
}

func decodeXMLEntities(s string) string {
	r := strings.NewReplacer(
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", `"`,
		"&apos;", "'",
	)
	return r.Replace(s)
}

func extractXMLTag(xmlStr, tag string) string {
	re := regexp.MustCompile(fmt.Sprintf(`<%s(?:\s[^>]*)?>([\s\S]*?)</%s>`, regexp.QuoteMeta(tag), regexp.QuoteMeta(tag)))
	m := re.FindStringSubmatch(xmlStr)
	if len(m) < 2 {
		return ""
	}
	return decodeXMLEntities(strings.TrimSpace(m[1]))
}

func extractXMLBlocks(xmlStr, tag string) []string {
	var out []string
	openTok := "<" + tag + ">"
	closeTok := "</" + tag + ">"
	cursor := 0
	for cursor < len(xmlStr) {
		startRel := strings.Index(xmlStr[cursor:], openTok)
		if startRel == -1 {
			break
		}
		start := cursor + startRel
		depth := 1
		scan := start + len(openTok)
		for depth > 0 && scan < len(xmlStr) {
			nextOpenRel := strings.Index(xmlStr[scan:], openTok)
			nextCloseRel := strings.Index(xmlStr[scan:], closeTok)
			if nextCloseRel == -1 {
				break
			}
			if nextOpenRel != -1 && nextOpenRel < nextCloseRel {
				depth++
				scan = scan + nextOpenRel + len(openTok)
			} else {
				depth--
				nextClose := scan + nextCloseRel
				if depth == 0 {
					out = append(out, xmlStr[start+len(openTok):nextClose])
					cursor = nextClose + len(closeTok)
					break
				}
				scan = nextClose + len(closeTok)
			}
		}
		if depth != 0 {
			break
		}
	}
	return out
}

func parseAwsInstancesXML(xmlStr, region string) []CloudDiscoveredInstance {
	sets := extractXMLBlocks(xmlStr, "instancesSet")
	results := make([]CloudDiscoveredInstance, 0)
	for _, setBlock := range sets {
		for _, block := range extractXMLBlocks(setBlock, "item") {
			instID := extractXMLTag(block, "instanceId")
			if instID == "" || !strings.HasPrefix(instID, "i-") {
				continue
			}
			stateBlock := extractXMLTag(block, "instanceState")
			stateName := strings.ToUpper(nonEmptyStr(extractXMLTag(stateBlock, "name"), "UNKNOWN"))
			if stateName == "TERMINATED" {
				continue
			}
			instType := nonEmptyStr(extractXMLTag(block, "instanceType"), "ec2")
			archRaw := strings.ToLower(extractXMLTag(block, "architecture"))
			arch := "x86_64"
			if strings.Contains(archRaw, "arm") {
				arch = "arm64"
			}
			placementBlock := extractXMLTag(block, "placement")
			zone := extractXMLTag(placementBlock, "availabilityZone")
			privateIP := extractXMLTag(block, "privateIpAddress")
			publicIP := extractXMLTag(block, "ipAddress")

			displayName := instID
			if tagSet := extractXMLTag(block, "tagSet"); tagSet != "" {
				for _, tagItem := range extractXMLBlocks(tagSet, "item") {
					if extractXMLTag(tagItem, "key") == "Name" {
						if v := extractXMLTag(tagItem, "value"); v != "" {
							displayName = v
						}
					}
				}
			}

			var nicID string
			var ipv6List []string
			seenV6 := make(map[string]bool)
			if eniSet := extractXMLTag(block, "networkInterfaceSet"); eniSet != "" {
				enis := extractXMLBlocks(eniSet, "item")
				if len(enis) > 0 {
					nicID = extractXMLTag(enis[0], "networkInterfaceId")
				}
				for _, eni := range enis {
					if v6Block := extractXMLTag(eni, "ipv6AddressesSet"); v6Block != "" {
						for _, v6Item := range extractXMLBlocks(v6Block, "item") {
							addr := extractXMLTag(v6Item, "ipv6Address")
							if parsed, err := netip.ParseAddr(addr); err == nil && parsed.Is6() && !parsed.Is4In6() {
								if !seenV6[addr] {
									seenV6[addr] = true
									ipv6List = append(ipv6List, addr)
								}
							}
						}
					}
				}
			}
			if ipv6List == nil {
				ipv6List = []string{}
			}

			results = append(results, CloudDiscoveredInstance{
				Provider:           "aws",
				InstanceID:         instID,
				DisplayName:        displayName,
				Region:             region,
				Zone:               zone,
				Shape:              instType,
				Architecture:       arch,
				Specs:              fmt.Sprintf("%s (%s)", instType, arch),
				LifecycleState:     stateName,
				NetworkInterfaceID: nicID,
				PrivateIP:          privateIP,
				PublicIP:           publicIP,
				IPv6List:           ipv6List,
			})
		}
	}
	return results
}

func awsLookupEipForInstance(ctx context.Context, region string, secrets store.CloudAccountSecrets, instanceID string) (allocID, assocID, publicIP string) {
	xmlStr, err := awsEC2Request(ctx, region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action":         "DescribeAddresses",
		"Filter.1.Name":  "instance-id",
		"Filter.1.Value.1": instanceID,
	})
	if err != nil {
		return "", "", ""
	}
	addrSet := extractXMLTag(xmlStr, "addressesSet")
	items := extractXMLBlocks(addrSet, "item")
	if len(items) == 0 {
		return "", "", ""
	}
	return extractXMLTag(items[0], "allocationId"), extractXMLTag(items[0], "associationId"), extractXMLTag(items[0], "publicIp")
}

func listAwsInstances(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets) ([]CloudDiscoveredInstance, error) {
	xmlStr, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action": "DescribeInstances",
	})
	if err != nil {
		return nil, err
	}
	instances := parseAwsInstancesXML(xmlStr, account.Region)

	if addrXML, addrErr := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action": "DescribeAddresses",
	}); addrErr == nil {
		type eipMeta struct{ allocID, assocID, pubIP string }
		eipMap := make(map[string]eipMeta)
		addrSet := extractXMLTag(addrXML, "addressesSet")
		for _, item := range extractXMLBlocks(addrSet, "item") {
			iid := extractXMLTag(item, "instanceId")
			aid := extractXMLTag(item, "allocationId")
			if iid != "" && aid != "" {
				eipMap[iid] = eipMeta{
					allocID: aid,
					assocID: extractXMLTag(item, "associationId"),
					pubIP:   extractXMLTag(item, "publicIp"),
				}
			}
		}
		for i := range instances {
			if eip, ok := eipMap[instances[i].InstanceID]; ok {
				instances[i].EipAllocationID = eip.allocID
				instances[i].EipAssociationID = eip.assocID
				if eip.pubIP != "" {
					instances[i].PublicIP = eip.pubIP
				}
			}
		}
	}
	return instances, nil
}

func getAwsInstanceDetail(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID string) (*CloudInstanceDetailResult, error) {
	xmlStr, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action":       "DescribeInstances",
		"InstanceId.1": instanceID,
	})
	if err != nil {
		return nil, err
	}
	list := parseAwsInstancesXML(xmlStr, account.Region)
	if len(list) == 0 {
		return nil, fmt.Errorf("AWS EC2 实例 %s 不存在或已终止", instanceID)
	}
	inst := list[0]
	allocID, assocID, eipIP := awsLookupEipForInstance(ctx, account.Region, secrets, instanceID)
	pubIP := inst.PublicIP
	if eipIP != "" {
		pubIP = eipIP
	}
	return &CloudInstanceDetailResult{
		LifecycleState:     inst.LifecycleState,
		Specs:              inst.Specs,
		Zone:               inst.Zone,
		NetworkInterfaceID: inst.NetworkInterfaceID,
		PublicIP:           pubIP,
		PublicIPPresent:    true,
		EipAllocationID:    allocID,
		EipAssociationID:   assocID,
		IPv6List:           inst.IPv6List,
	}, nil
}

func awsPowerAction(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, action string) (string, error) {
	switch action {
	case "SOFTRESET":
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "RebootInstances",
			"InstanceId.1": instanceID,
		}); err != nil {
			return "", err
		}
		return "REBOOTING", nil
	case "RESET":
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "StopInstances",
			"InstanceId.1": instanceID,
			"Force":        "true",
		}); err != nil {
			return "", err
		}
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "StartInstances",
			"InstanceId.1": instanceID,
		}); err != nil {
			return "STOPPING", nil
		}
		return "PENDING", nil
	case "START":
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "StartInstances",
			"InstanceId.1": instanceID,
		}); err != nil {
			return "", err
		}
		return "PENDING", nil
	default:
		params := map[string]string{
			"Action":       "StopInstances",
			"InstanceId.1": instanceID,
		}
		if action == "STOP" {
			params["Force"] = "true"
		}
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, params); err != nil {
			return "", err
		}
		return "STOPPING", nil
	}
}

func awsAllocateAndBindIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, oldAllocID, oldAssocID string) (newAddr, allocID, assocID string, err error) {
	allocXML, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action": "AllocateAddress",
		"Domain": "vpc",
	})
	if err != nil {
		return "", "", "", err
	}
	newAddr = extractXMLTag(allocXML, "publicIp")
	allocID = extractXMLTag(allocXML, "allocationId")
	if newAddr == "" || allocID == "" {
		return "", "", "", errors.New("AWS 返回的 Elastic IP 数据无效")
	}

	assocXML, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action":             "AssociateAddress",
		"InstanceId":         instanceID,
		"AllocationId":       allocID,
		"AllowReassociation": "true",
	})
	if err != nil {
		_, _ = awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "ReleaseAddress",
			"AllocationId": allocID,
		})
		return "", "", "", err
	}
	assocID = extractXMLTag(assocXML, "associationId")

	if oldAllocID != "" && oldAllocID != allocID {
		if oldAssocID != "" {
			_, _ = awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
				"Action":        "DisassociateAddress",
				"AssociationId": oldAssocID,
			})
		}
		_, _ = awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":       "ReleaseAddress",
			"AllocationId": oldAllocID,
		})
	}
	return newAddr, allocID, assocID, nil
}

func awsDeletePublicIPv4(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, instanceID, allocID, assocID string) error {
	if allocID == "" || assocID == "" {
		a, s, _ := awsLookupEipForInstance(ctx, account.Region, secrets, instanceID)
		if allocID == "" {
			allocID = a
		}
		if assocID == "" {
			assocID = s
		}
	}
	if allocID == "" {
		return errors.New("该 EC2 实例当前使用的是自动分配公网 IP（非 Elastic IP），AWS 不支持直接删除，请点击「更换 IPv4」改绑新 Elastic IP。")
	}
	if assocID != "" {
		if _, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
			"Action":        "DisassociateAddress",
			"AssociationId": assocID,
		}); err != nil {
			return err
		}
	}
	_, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action":       "ReleaseAddress",
		"AllocationId": allocID,
	})
	return err
}

func awsAddIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, requestedAddr string) (string, error) {
	params := map[string]string{
		"Action":             "AssignIpv6Addresses",
		"NetworkInterfaceId": nicID,
	}
	if parsed, err := netip.ParseAddr(strings.TrimSpace(requestedAddr)); err == nil && parsed.Is6() && !parsed.Is4In6() {
		params["Ipv6Addresses.1"] = strings.TrimSpace(requestedAddr)
	} else {
		params["Ipv6AddressCount"] = "1"
	}
	xmlStr, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, params)
	if err != nil {
		return "", err
	}
	setBlock := extractXMLTag(xmlStr, "assignedIpv6Addresses")
	ip := extractXMLTag(setBlock, "item")
	if ip == "" {
		ip = strings.TrimSpace(requestedAddr)
	}
	if ip == "" {
		return "", errors.New("AWS 未返回分配的 IPv6 地址（请确认 VPC/子网已开启 IPv6 CIDR）")
	}
	return ip, nil
}

func awsDeleteIPv6(ctx context.Context, account store.StoredCloudAccount, secrets store.CloudAccountSecrets, nicID, address string) error {
	_, err := awsEC2Request(ctx, account.Region, secrets.AccessKeyID, secrets.SecretKey, map[string]string{
		"Action":             "UnassignIpv6Addresses",
		"NetworkInterfaceId": nicID,
		"Ipv6Addresses.1":    address,
	})
	return err
}
