// Usage: RAGuardWin.exe -p 2000::/3

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <cstdint>
#include <cstring>
#include <vector>
#include <string>
#include <array>
#include <iostream>
#include <optional>
#include "windivert.h"

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Iphlpapi.lib")


using Ipv6Net = std::array<uint8_t, 16>; // 网络序 16 字节

// 解析为网络序 16 字节
static bool parse_ipv6_to_net_bytes(const char* s, Ipv6Net& out) {
    // WinDivertHelperParseIPv6Address returns host-order 32-bit words.
    // Convert to network-order before emitting raw 16 bytes.
    UINT32 host32[4] = {0};
    if (!WinDivertHelperParseIPv6Address(s, host32)) return false;
    UINT32 net32[4] = {0};
    WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(host32),
                                   reinterpret_cast<UINT*>(net32));
    std::memcpy(out.data(), net32, 16);
    return true;
}

// 基于网络序字节的前缀匹配，避免 32 位词序问题
static bool ipv6_prefix_equal_net(const uint8_t* a, const uint8_t* b, uint8_t prefixLen) {
    uint32_t fullBytes = prefixLen / 8;
    uint32_t remBits   = prefixLen % 8;
    if (fullBytes > 0) {
        if (std::memcmp(a, b, fullBytes) != 0) return false;
    }
    if (remBits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
        if ( (a[fullBytes] & mask) != (b[fullBytes] & mask) ) return false;
    }
    return true;
}

// FE80::/10 链路本地判断（按字节）
static bool is_link_local_v6(const UINT32 srcAddrNet[4]) {
    uint8_t b[16];
    std::memcpy(b, srcAddrNet, 16);
    return (b[0] == 0xFE) && ((b[1] & 0xC0) == 0x80); // FE80..FEBF
}

// 检查IPv6地址是否为链路本地地址
static bool is_link_local_v6_bytes(const uint8_t addr[16]) {
    return (addr[0] == 0xFE) && ((addr[1] & 0xC0) == 0x80);
}

// 检查IPv6地址是否匹配允许的前缀
static bool is_allowed_address(const uint8_t addr[16], const uint8_t* allowedPrefix, uint8_t prefixLen) {
    return ipv6_prefix_equal_net(addr, allowedPrefix, prefixLen);
}

// 删除除指定网关外的所有其他网关路由
static void remove_routes_except_gateway(UINT32 interfaceIndex, const uint8_t* allowedGateway) {
    PMIB_IPFORWARD_TABLE2 pTable = nullptr;
    DWORD result = GetIpForwardTable2(AF_INET6, &pTable);
    
    if (result != NO_ERROR) {
        std::cerr << "GetIpForwardTable2 failed: " << result << "\n";
        return;
    }

    char allowedGatewayStr[128] = {};
    UINT32 hostOrder[4];
    std::memcpy(hostOrder, allowedGateway, 16);
    UINT32 netOrder[4];
    WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(hostOrder), netOrder);
    WinDivertHelperFormatIPv6Address(netOrder, allowedGatewayStr, sizeof(allowedGatewayStr));

    std::cout << "Removing all routes except those via allowed gateway: " << allowedGatewayStr << " on interface " << interfaceIndex << "\n";

    for (ULONG i = 0; i < pTable->NumEntries; i++) {
        PMIB_IPFORWARD_ROW2 pRow = &pTable->Table[i];
        
        // 只处理指定接口的IPv6路由
        if (pRow->InterfaceIndex != interfaceIndex || 
            pRow->DestinationPrefix.Prefix.si_family != AF_INET6) {
            continue;
        }

        // 检查网关地址
        if (pRow->NextHop.si_family == AF_INET6) {
            const uint8_t* routeGateway = reinterpret_cast<const uint8_t*>(&pRow->NextHop.Ipv6.sin6_addr);
            
            // 跳过允许的网关路由
            if (std::memcmp(routeGateway, allowedGateway, 16) == 0) {
                continue;
            }
            
            // 跳过链路本地网关（这些通常是合法的本地路由）
            if (is_link_local_v6_bytes(routeGateway)) {
                // 但如果允许的网关也是链路本地的，则只保留完全匹配的
                if (is_link_local_v6_bytes(allowedGateway)) {
                    // 如果不是我们允许的链路本地网关，删除它
                } else {
                    // 如果允许的网关不是链路本地的，保留所有链路本地网关
                    continue;
                }
            }
            
            // 删除这个不被允许的网关路由
            char gatewayStr[128] = {};
            UINT32 gwHostOrder[4];
            std::memcpy(gwHostOrder, routeGateway, 16);
            UINT32 gwNetOrder[4];
            WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(gwHostOrder), gwNetOrder);
            WinDivertHelperFormatIPv6Address(gwNetOrder, gatewayStr, sizeof(gatewayStr));
            
            char destStr[128] = {};
            const uint8_t* destAddr = reinterpret_cast<const uint8_t*>(&pRow->DestinationPrefix.Prefix.Ipv6.sin6_addr);
            UINT32 destHostOrder[4];
            std::memcpy(destHostOrder, destAddr, 16);
            UINT32 destNetOrder[4];
            WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(destHostOrder), destNetOrder);
            WinDivertHelperFormatIPv6Address(destNetOrder, destStr, sizeof(destStr));

            MIB_IPFORWARD_ROW2 deleteRow = *pRow;
            DWORD deleteResult = DeleteIpForwardEntry2(&deleteRow);
            
            if (deleteResult == NO_ERROR) {
                std::cout << "Removed route to " << destStr << "/" << (int)pRow->DestinationPrefix.PrefixLength 
                          << " via unauthorized gateway " << gatewayStr << "\n";
            } else {
                std::cout << "Failed to remove route to " << destStr << "/" << (int)pRow->DestinationPrefix.PrefixLength 
                          << " via gateway " << gatewayStr << " (error: " << deleteResult << ")\n";
            }
        }
    }

    FreeMibTable(pTable);
}

// 清除指定接口上不合规的IPv6地址，并可选择性删除网关路由
static void cleanup_ipv6_addresses_and_routes(UINT32 interfaceIndex, const uint8_t* allowedPrefix, uint8_t prefixLen, const uint8_t* allowedGateway = nullptr) {
    PMIB_UNICASTIPADDRESS_TABLE pTable = nullptr;
    DWORD result = GetUnicastIpAddressTable(AF_INET6, &pTable);
    
    if (result != NO_ERROR) {
        std::cerr << "GetUnicastIpAddressTable failed: " << result << "\n";
        return;
    }

    std::cout << "Checking " << pTable->NumEntries << " IPv6 addresses on interface " << interfaceIndex << "\n";

    for (ULONG i = 0; i < pTable->NumEntries; i++) {
        PMIB_UNICASTIPADDRESS_ROW pRow = &pTable->Table[i];
        
        // 只处理指定接口的IPv6地址
        if (pRow->InterfaceIndex != interfaceIndex || pRow->Address.si_family != AF_INET6) {
            continue;
        }

        const uint8_t* addrBytes = reinterpret_cast<const uint8_t*>(&pRow->Address.Ipv6.sin6_addr);
        
        // 保留链路本地地址
        if (is_link_local_v6_bytes(addrBytes)) {
            continue;
        }

        // 保留回环地址 (::1)
        bool isLoopback = true;
        for (int j = 0; j < 15; j++) {
            if (addrBytes[j] != 0) {
                isLoopback = false;
                break;
            }
        }
        if (isLoopback && addrBytes[15] == 1) {
            continue;
        }

        // 检查是否匹配允许的前缀
        if (is_allowed_address(addrBytes, allowedPrefix, prefixLen)) {
            continue; // 保留允许的地址
        }

        // 删除不合规的地址
        char addrStr[128] = {};
        
        // 使用WinDivert函数格式化IPv6地址
        UINT32 hostOrder[4];
        std::memcpy(hostOrder, addrBytes, 16);
        UINT32 netOrder[4];
        WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(hostOrder), netOrder);
        WinDivertHelperFormatIPv6Address(netOrder, addrStr, sizeof(addrStr));
        
        MIB_UNICASTIPADDRESS_ROW deleteRow = *pRow;
        DWORD deleteResult = DeleteUnicastIpAddressEntry(&deleteRow);
        
        if (deleteResult == NO_ERROR) {
            std::cout << "Removed non-compliant IPv6 address: " << addrStr << "\n";
        } else {
            std::cout << "Failed to remove IPv6 address " << addrStr << " (error: " << deleteResult << ")\n";
        }
    }

    FreeMibTable(pTable);
    
    // 如果指定了允许的网关，删除除此之外的所有其他网关路由
    if (allowedGateway != nullptr) {
        remove_routes_except_gateway(interfaceIndex, allowedGateway);
    }
}

// ---- 配置 ----
struct Config {
    // 允许的前缀（网络序，单条示例）
    std::optional<Ipv6Net> allowedPrefix;
    uint8_t allowedPrefixLen{0};
};

// ---- RA 选项（TLV） ----
#pragma pack(push, 1)
struct NdOptHdr { uint8_t type; uint8_t len8; };           // len8 单位=8字节（含头部2字节）
struct NdOptPrefixInformation {
    uint8_t  prefixLen;          // 位数
    uint8_t  flags;              // L/A 等
    uint32_t validLifetime;      // 网络序
    uint32_t preferredLifetime;  // 网络序
    uint32_t reserved;           // 网络序
    uint8_t  prefix[16];         // 网络序
};
#pragma pack(pop)

static bool ra_contains_allowed_prefix(const uint8_t* icmpv6, UINT icmpLen,
                                       const uint8_t* allowNetBytes, uint8_t allowLen)
{
    // ICMPv6头(4) + RA固定字段(12)，选项从偏移16开始
    const UINT start = 16;
    if (icmpLen < start) return false;
    UINT off = start;

    while (off + sizeof(NdOptHdr) <= icmpLen) {
        const NdOptHdr* h = reinterpret_cast<const NdOptHdr*>(icmpv6 + off);
        if (h->len8 == 0) break; // 防御
        UINT optBytes = static_cast<UINT>(h->len8) * 8; // 含头部
        if (off + optBytes > icmpLen) break;

                if (h->type == 3 /* Prefix Information */ &&
                        optBytes >= sizeof(NdOptHdr) + sizeof(NdOptPrefixInformation)) {
            auto* pio = reinterpret_cast<const NdOptPrefixInformation*>(icmpv6 + off + sizeof(NdOptHdr));
            uint8_t pfxLen = pio->prefixLen;
            if (pfxLen >= allowLen) {
                const uint8_t* pfxBytes = pio->prefix;
                // 纯网络序字节前缀匹配
                if (ipv6_prefix_equal_net(pfxBytes, allowNetBytes, allowLen)) return true;
            }
        }
        off += optBytes;
    }
    return false;
}

// ---- 启动时发送 Router Solicitation ----
// 在指定接口上发送一个最小的 RS（ICMPv6 Type=133, Code=0, HL=255, 目的地址 ff02::2）
// ---- 使用原生套接字发送 Router Solicitation ----
struct ICMPv6_RS { UINT8 type; UINT8 code; UINT16 checksum; UINT32 reserved; };

static std::vector<uint8_t> make_sllao(const uint8_t mac[6]) {
    std::vector<uint8_t> opt(8);
    opt[0] = 1; // Source Link-Layer Address
    opt[1] = 1; // length in units of 8 octets
    opt[2] = mac[0]; opt[3] = mac[1]; opt[4] = mac[2];
    opt[5] = mac[3]; opt[6] = mac[4]; opt[7] = mac[5];
    return opt;
}

static bool pick_linklocal_ipv6(IP_ADAPTER_ADDRESSES* a, IN6_ADDR& outAddr) {
    for (auto* ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
        if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET6) {
            auto* sa6 = reinterpret_cast<sockaddr_in6*>(ua->Address.lpSockaddr);
            if ((sa6->sin6_addr.s6_bytes[0] == 0xfe) && ((sa6->sin6_addr.s6_bytes[1] & 0xc0) == 0x80)) {
                outAddr = sa6->sin6_addr;
                return true;
            }
        }
    }
    return false;
}

static void send_router_solicitations_raw() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed\n";
        return;
    }

    ULONG outBufLen = 0;
    DWORD dwRet = GetAdaptersAddresses(AF_INET6,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST,
        nullptr, nullptr, &outBufLen);
    if (dwRet != ERROR_BUFFER_OVERFLOW) { WSACleanup(); return; }
    std::vector<uint8_t> buf(outBufLen);
    IP_ADAPTER_ADDRESSES* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    dwRet = GetAdaptersAddresses(AF_INET6,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST,
        nullptr, addrs, &outBufLen);
    if (dwRet != NO_ERROR) { WSACleanup(); return; }

    for (auto* a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        DWORD ifIndex = a->Ipv6IfIndex ? a->Ipv6IfIndex : a->IfIndex;
        if (ifIndex == 0) continue;

        SOCKET s = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
        if (s == INVALID_SOCKET) { continue; }

        int hop = 255;
        setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (char*)&hop, sizeof(hop));
        setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, (char*)&hop, sizeof(hop));
        setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_IF, (char*)&ifIndex, sizeof(ifIndex));

        int cksum_off = 2; // checksum offset within ICMPv6 header
        setsockopt(s, IPPROTO_IPV6, IPV6_CHECKSUM, (char*)&cksum_off, sizeof(cksum_off));

        IN6_ADDR src_ll{}; bool has_src_ll = pick_linklocal_ipv6(a, src_ll);
        if (has_src_ll) {
            sockaddr_in6 bind6{}; bind6.sin6_family = AF_INET6; bind6.sin6_addr = src_ll; bind6.sin6_scope_id = ifIndex;
            bind(s, reinterpret_cast<sockaddr*>(&bind6), sizeof(bind6));
        }

        ICMPv6_RS rs{}; rs.type = 133; rs.code = 0; rs.checksum = 0; rs.reserved = 0;

        std::vector<uint8_t> payload;
        payload.resize(sizeof(ICMPv6_RS));
        std::memcpy(payload.data(), &rs, sizeof(ICMPv6_RS));

        if (a->PhysicalAddressLength >= 6) {
            uint8_t mac[6] = {0};
            std::memcpy(mac, a->PhysicalAddress, 6);
            auto opt = make_sllao(mac);
            payload.insert(payload.end(), opt.begin(), opt.end());
        }

        sockaddr_in6 dst{}; dst.sin6_family = AF_INET6; dst.sin6_scope_id = ifIndex;
        inet_pton(AF_INET6, "ff02::2", &dst.sin6_addr);

        int ret = sendto(s, reinterpret_cast<const char*>(payload.data()), (int)payload.size(), 0,
                          reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
        if (ret == SOCKET_ERROR) {
            std::cerr << "sendto RS failed on IfIdx=" << ifIndex << ": " << WSAGetLastError() << "\n";
        } else {
            std::wcout << L"已在接口 [" << (a->FriendlyName ? a->FriendlyName : L"(unknown)")
                       << L"] 发送 Router Solicitation (" << ret << L" 字节)\n";
        }

        closesocket(s);
    }

    WSACleanup();
}

static void usage() {
    std::cout << "Usage:\n"
              << "  RAGuardWin.exe [-p prefix/length]\n"
              << "  Default: RAGuardWin.exe (uses 2000::/3)\n"
              << "  Custom:  RAGuardWin.exe -p 2001:db8:1::/64\n";
}

// ---- 主体 ----
static int app_main(int argc, char** argv) {
    Config cfg;
    
    // 设置默认值：2000::/3
    std::string defaultPrefix = "2000::/3";
    bool hasCustomPrefix = false;
    
    // 简单参数解析
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-p" && i+1 < argc) {
            std::string s = argv[++i];
            auto slash = s.find('/');
            if (slash == std::string::npos) { std::cerr << "Invalid prefix format\n"; return 1; }
            std::string ip = s.substr(0, slash);
            int len = std::stoi(s.substr(slash+1));
            if (len < 0 || len > 128) { std::cerr << "Bad prefix len\n"; return 1; }
            Ipv6Net n{};
            if (!parse_ipv6_to_net_bytes(ip.c_str(), n)) { std::cerr << "Invalid IPv6 in -p\n"; return 1; }
            cfg.allowedPrefix = n;
            cfg.allowedPrefixLen = static_cast<uint8_t>(len);
            hasCustomPrefix = true;
        }
    }
    
    // 如果没有指定前缀，使用默认值
    if (!hasCustomPrefix) {
        auto slash = defaultPrefix.find('/');
        std::string ip = defaultPrefix.substr(0, slash);
        int len = std::stoi(defaultPrefix.substr(slash+1));
        Ipv6Net n{};
        if (!parse_ipv6_to_net_bytes(ip.c_str(), n)) { 
            std::cerr << "Failed to parse default prefix\n"; 
            return 1; 
        }
        cfg.allowedPrefix = n;
        cfg.allowedPrefixLen = static_cast<uint8_t>(len);
        std::cout << "Using default prefix: " << defaultPrefix << "\n";
    }

    // 过滤器：只拦截“可被主机接受的 RA”
    //  - inbound ICMPv6 Type 134 + Code 0
    //  - HopLimit==255（RFC4861/7113）
    //  - 非分片（RFC6980）
    const char* FILTER =
        "inbound and ipv6 and icmpv6 and "
        "icmpv6.Type == 134 and icmpv6.Code == 0 and "
        "ipv6.HopLimit == 255 and !fragment";

    HANDLE h = WinDivertOpen(FILTER, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        std::cerr << "WinDivertOpen failed: " << GetLastError() << "\n";
        return 2;
    }
    std::cout << "RA-Guard running (PrefixAllow)...\n";

    // 启动即发送一次 Router Solicitation，主动触发 RA（使用原生套接字）
    send_router_solicitations_raw();

    std::vector<uint8_t> packet(65535);
    WINDIVERT_ADDRESS addr{};
    UINT pktLen = 0;

    while (true) {
        if (!WinDivertRecv(h, packet.data(), (UINT)packet.size(), &pktLen, &addr)) continue;

        PWINDIVERT_IPV6HDR ip6 = nullptr;
        PWINDIVERT_ICMPV6HDR ic6 = nullptr;
        if (!WinDivertHelperParsePacket(packet.data(), pktLen,
                                        nullptr, &ip6, nullptr, nullptr, &ic6,
                                        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr)) {
            continue; // 非 IPv6/ICMPv6
        }
        if (!ip6 || !ic6 || ic6->Type != 134 || ic6->Code != 0) {
            continue;
        }
        // 规范要求 RA 源必须链路本地（FE80::/10）
        if (!is_link_local_v6(ip6->SrcAddr)) {
            // 不做额外处理，直接丢弃（主机侧也会因HL或源地址判定而拒绝）
            continue;
        }

        const uint8_t* icmpv6 = reinterpret_cast<const uint8_t*>(ic6);
        UINT icmpLen = ntohs(ip6->Length); // IPv6 Payload 长度（含ICMPv6）
        bool allow = ra_contains_allowed_prefix(
            icmpv6, icmpLen, cfg.allowedPrefix->data(), cfg.allowedPrefixLen
        );

        if (allow) {
            // 当RA被允许时，清除IPv6地址并只保留这个合法网关的路由
            const uint8_t* allowedGateway = reinterpret_cast<const uint8_t*>(ip6->SrcAddr);
            cleanup_ipv6_addresses_and_routes(addr.Network.IfIdx, cfg.allowedPrefix->data(), cfg.allowedPrefixLen, allowedGateway);
            
            // 放行：把捕获的包原样回注（未修改，无需重算校验和，文档明确）
            WinDivertSend(h, packet.data(), pktLen, nullptr, &addr);
            std::cout << "Allowed RA from ";
            char srcStr[128] = {};
            UINT32 tmpNet[4];
            WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(ip6->SrcAddr), tmpNet);
            WinDivertHelperFormatIPv6Address(tmpNet, srcStr, sizeof(srcStr));
            std::cout << srcStr << "\n";
        } else {
            // 当RA被阻止时，只清除不合规的IPv6地址，不处理路由
            cleanup_ipv6_addresses_and_routes(addr.Network.IfIdx, cfg.allowedPrefix->data(), cfg.allowedPrefixLen);
            
            std::cout << "Blocked RA from ";
            char srcStr[128] = {};
            UINT32 tmpNet[4];
            WinDivertHelperHtonIpv6Address(reinterpret_cast<const UINT*>(ip6->SrcAddr), tmpNet);
            WinDivertHelperFormatIPv6Address(tmpNet, srcStr, sizeof(srcStr));
            std::cout << srcStr << "\n";
        }
    }

    WinDivertClose(h);
    return 0;
}

#ifdef _WIN32
// Windows 子系统入口，隐藏控制台窗口
int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR lpCmdLine, int) {
    // 将宽字符命令行转换为 ANSI argv 以复用现有解析
    int argc = 0;
    LPWSTR* argvW = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::string> argsUtf8;
    argsUtf8.reserve(argc);
    std::vector<char*> argvA;
    argvA.reserve(argc);
    for (int i = 0; i < argc; ++i) {
        int len = WideCharToMultiByte(CP_UTF8, 0, argvW[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s(len ? len - 1 : 0, '\0');
        if (len > 0) {
            WideCharToMultiByte(CP_UTF8, 0, argvW[i], -1, s.data(), len, nullptr, nullptr);
        }
        argsUtf8.push_back(std::move(s));
    }
    LocalFree(argvW);
    for (auto& s : argsUtf8) argvA.push_back(s.data());
    return app_main(static_cast<int>(argvA.size()), argvA.data());
}
#endif
