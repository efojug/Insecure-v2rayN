using System.Globalization;

namespace ServiceLib.Common;

public static class LinuxAutoRedirectTexts
{
    private static bool IsZh =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.OrdinalIgnoreCase);

    public static string TbTunAutoRedirect =>
        IsZh ? "Linux 自动透明重定向 (auto_redirect)" : "Linux Auto Redirect (auto_redirect)";

    public static string TbTunAutoRedirectTip =>
        IsZh ? "使用 nftables 自动重定向流量（仅 sing-box 主核心且开启 AutoRoute 时生效）"
             : "Redirect traffic via nftables (effective only on Linux with sing-box main core and AutoRoute enabled)";

    public static string TbTunAutoBypassDirect =>
        IsZh ? "自动将符合条件的 Direct 规则优化为内核直通"
             : "Auto-optimize eligible Direct rules to kernel bypass";

    public static string TbTunAutoBypassDirectTip =>
        IsZh ? "自动为路由表中的 Direct 规则（含 IP、geoip、geosite 及自定义规则集）添加 action=bypass 并保留 outbound=direct 回退，交由 sing-box 首包预匹配按需直通"
             : "Automatically add action=bypass (keeping outbound=direct fallback) to eligible Direct rules so sing-box PreMatch can kernel-bypass whenever safe";

    public static string TbTunDnsReverseMapping =>
        IsZh ? "启用 DNS 反向映射优化 TCP 直连预匹配 (reverse_mapping)"
             : "Enable DNS reverse mapping for TCP PreMatch bypass (reverse_mapping)";

    public static string TbTunDnsReverseMappingTip =>
        IsZh ? "开启 dns.reverse_mapping 并在 TUN TCP 首包已知域名时跳过重复 sniff，让 Steam 下载、国内视频等 TCP 大流量走内核直通（建议配合 DNS 设置中的「FakeIP + 仅代理域名使用 FakeIP」开启，避免共享 CDN IP 串域名）"
             : "Enable dns.reverse_mapping and skip redundant sniff on TUN TCP SYN when domain is already known so TCP direct downloads/streams can kernel-bypass (pair with Selective FakeIP to avoid shared CDN IP ambiguity)";

    public static string TbProxyOnlyFakeIP =>
        IsZh ? "仅代理域名使用 FakeIP"
             : "FakeIP for proxy domains only";

    public static string TbProxyOnlyFakeIPTips =>
        IsZh ? "开启后仅对代理域名返回 FakeIP（并自动拦截其 HTTPS/SVCB 记录防止泄漏真实共享 IP），直连域名保持真实双栈 IP 解析"
             : "Only return FakeIP for proxied domains (and suppress their HTTPS/SVCB records to prevent real shared-IP leaks), keeping real dual-stack IPs for direct domains";

    public static string TbTunIncludeInterface =>
        IsZh ? "接管网卡列表 (include_interface)" : "Include Interfaces (include_interface)";

    public static string TbTunIncludeInterfaceTip =>
        IsZh ? "区分大小写，逗号分隔；同时接管本机与网桥可填 lo,br0，留空不限制接口"
             : "Case-sensitive, comma-separated (e.g. lo,br0 to cover host + bridge; leave empty for no filter)";

    public static string TbTunIncludeMacAddress =>
        IsZh ? "接管源 MAC (include_mac_address)" : "Include Source MACs (include_mac_address)";

    public static string TbTunIncludeMacAddressTip =>
        IsZh ? "6 字节单播 MAC，逗号分隔（需 sing-box ≥ 1.14）；留空则不按 MAC 限制"
             : "6-byte unicast MACs, comma-separated (requires sing-box >= 1.14; leave empty for no MAC filter)";

    public static string TbTunRouteExcludeAddressSet =>
        IsZh ? "排除 IP 规则集 (route_exclude_address_set)" : "Exclude IP Rule-Sets (route_exclude_address_set)";

    public static string TbTunRouteExcludeAddressSetTip =>
        IsZh ? "仅填本地 srss 或自定义规则集中纯目的 ip_cidr 的规则集 tag（跨 Rule/Global 模式在内核 nftables 直接放行，不支持端口/来源条件）"
             : "Tags of verified local/inline pure destination ip_cidr rule-sets (bypassed in kernel nftables across all modes; no port/source filters)";

    public static string TbTunPreMatchBypass =>
        IsZh ? "预匹配内核直通 (action=bypass)" : "Pre-Match Kernel Bypass (action=bypass)";

    public static string TbTunPreMatchBypassTip =>
        IsZh ? "每行一条，仅 Rule 模式生效：协议(udp/tcp)|目标CIDR|端口或范围[|src=源CIDR][|direct]，例：udp|198.51.100.0/24|27000-27100"
             : "One per line (Rule mode): proto(udp/tcp)|dst_cidrs|ports[|src=src_cidrs][|direct], e.g. udp|198.51.100.0/24|27000-27100";

    public static string TbTunBridgeNotifySocket =>
        IsZh ? "网桥联动 Unix Socket" : "Bridge Notify Unix Socket";

    public static string TbTunBridgeNotifySocketTip =>
        IsZh ? "可选，启停时通知外部网桥服务撤销/复核选流（默认 /run/v2rayn-bridge/notify.sock，无监听自动忽略）"
             : "Optional Unix socket to notify external bridge daemon on core stop/start (default /run/v2rayn-bridge/notify.sock)";

    public static string MsgAutoRedirectRequiresAutoRoute =>
        IsZh ? "启用 Linux auto_redirect 时必须同时开启 AutoRoute。"
             : "AutoRoute must be enabled when Linux auto_redirect is turned on.";

    public static string MsgAutoRedirectSkippedPreCore =>
        IsZh ? "当前连接启用了独立前置核心或主核心非 sing-box 生成配置，Linux auto_redirect 未生效。"
             : "Linux auto_redirect was skipped because an independent pre-socks core is active or the main core is not generated sing-box.";

    public static string MsgAutoRedirectFullTemplateWarning =>
        IsZh ? "已启用完整 TUN 配置模板，模板主体将替代自动生成的 TUN/路由字段，请检查最终配置 JSON 是否包含所需的 auto_redirect 设置。"
             : "A non-empty Full TUN Config Template is enabled and replaces generated TUN/route fields; please verify auto_redirect in the final JSON.";

    public static string MsgAutoRedirectRoutingMarkConflict(string source) =>
        IsZh ? $"Linux auto_redirect 与自定义标记 ({source}) 存在冲突，已中止更新并保留原运行实例。"
             : $"Linux auto_redirect conflicts with custom mark setting ({source}); configuration update aborted.";

    public static string MsgInvalidIncludeInterface(string value) =>
        IsZh ? $"无效的 Linux 网卡名称: '{value}'（需为 1-15 字节合法接口名，不含空格、'/' 或 ':'）。"
             : $"Invalid Linux interface name: '{value}' (must be 1-15 bytes without whitespace, '/', or ':').";

    public static string MsgInvalidIncludeMacAddress(string value) =>
        IsZh ? $"无效的源 MAC 地址: '{value}'（需为 6 字节单播 MAC，如 02:00:00:00:00:01）。"
             : $"Invalid source MAC address: '{value}' (must be a 6-byte unicast MAC such as 02:00:00:00:00:01).";

    public static string MsgSingboxVersionTooOldForMac(string detectedVersion) =>
        IsZh ? $"include_mac_address 需要 sing-box 1.14 及以上版本（当前检测到 {detectedVersion}）。"
             : $"include_mac_address requires sing-box >= 1.14 (detected {detectedVersion}).";

    public static string MsgSingboxVersionTooOldForBypass(string detectedVersion) =>
        IsZh ? $"action=bypass 预匹配直通需要 sing-box 1.13 及以上版本（当前检测到 {detectedVersion}）。"
             : $"action=bypass pre-match rules require sing-box >= 1.13 (detected {detectedVersion}).";

    public static string MsgSingboxVersionTooOldForDnsMode(string detectedVersion) =>
        IsZh ? $"显式 TUN dns_mode 需要 sing-box 1.14 及以上版本（当前检测到 {detectedVersion}）。"
             : $"Explicit TUN dns_mode requires sing-box >= 1.14 (detected {detectedVersion}).";

    public static string MsgSingboxVersionUnknownForMac =>
        IsZh ? "未能解析当前 sing-box 版本号，请确认内核版本 ≥ 1.14 以支持 include_mac_address。"
             : "Could not parse installed sing-box version; ensure sing-box >= 1.14 for include_mac_address.";

    public static string MsgSingboxConfigCheckFailed(string detail) =>
        IsZh ? $"候选配置未通过 sing-box check 预检，已保留原运行实例：{detail}"
             : $"Candidate configuration failed 'sing-box check' preflight (existing instance preserved): {detail}";

    public static string MsgInvalidRouteExcludeAddressSet(string tag, string reason) =>
        IsZh ? $"无效的 TUN 排除 IP 规则集 '{tag}'：{reason}"
             : $"Invalid TUN exclude IP rule-set '{tag}': {reason}";

    public static string MsgInvalidPreMatchBypassRule(string detail) =>
        IsZh ? $"预匹配内核直通 (action=bypass) 配置无效：{detail}"
             : $"Invalid pre-match bypass rule: {detail}";

    public static string MsgPreMatchBypassShadowsRuleWarning(string detail) =>
        IsZh ? $"预匹配内核直通规则位于通用嗅探与常规路由之前，可能覆盖现有规则：{detail}"
             : $"Pre-match bypass rule precedes generic sniff and user rules and may override: {detail}";

    public static string MsgInvalidBridgeNotifySocketPath(string path) =>
        IsZh ? $"无效的网桥通知 Unix Socket 路径 '{path}'（必须是以 '/' 开头的绝对路径且长度不超过 100 字节）。"
             : $"Invalid bridge notify Unix socket path '{path}' (must be an absolute path starting with '/' and <= 100 bytes).";

    public static string TbCheckSnapshotUpdate =>
        IsZh ? "检查 Snapshot (最新构建)" : "Check Snapshot (Latest Build)";

    public static string MsgSnapshotNotFound =>
        IsZh ? "暂未找到可用的 snapshot 预发布构建。" : "No snapshot pre-release build found yet.";

    public static string MsgAlreadyLatestSnapshot(string shortSha) =>
        IsZh ? $"当前已是最新 Snapshot 构建 ({shortSha})"
             : $"Already on latest Snapshot build ({shortSha})";

    public static string MsgNewSnapshotAvailable(string remoteShortSha, string localShortSha) =>
        string.IsNullOrEmpty(localShortSha)
            ? (IsZh ? $"发现最新 Snapshot 构建: {remoteShortSha}" : $"New Snapshot build available: {remoteShortSha}")
            : (IsZh ? $"发现最新 Snapshot 构建: {remoteShortSha}（当前: {localShortSha}）"
                    : $"New Snapshot build available: {remoteShortSha} (current: {localShortSha})");

    public static string TbLinuxTunService =>
        IsZh ? "受限 TUN 系统服务" : "Restricted TUN Service";

    public static string TbLinuxTunServiceTip =>
        IsZh ? "通过最小权限 systemd 服务 (CAP_NET_ADMIN + 只读沙箱) 免密无人值守拉起 TUN，无需保存明文 sudo 密码"
             : "Run TUN unattended via capability-bounded systemd service (CAP_NET_ADMIN + read-only sandbox) without storing plaintext sudo password";

    public static string BtnInstallOrRepairTunService =>
        IsZh ? "安装 / 修复服务" : "Install / Repair Service";

    public static string MsgLinuxTunServiceReady =>
        IsZh ? "已就绪 (免密无人值守已激活)" : "Ready (Unattended passwordless TUN active)";

    public static string MsgLinuxTunServiceNotReady =>
        IsZh ? "未就绪 (点击安装/修复)" : "Not ready (Click Install / Repair)";

    public static string MsgLinuxTunServiceInstalledOk =>
        IsZh ? "v2rayn-tun 受限系统服务已就绪，今后开机和重启均可免密自动启用 TUN。"
             : "v2rayn-tun restricted system service is ready for unattended TUN startup.";

    public static string TbSettingsQuicPolicy4Sbox =>
        IsZh ? "UDP 443 / QUIC 策略 (sing-box)" : "UDP 443 / QUIC Policy (sing-box)";

    public static string TbSettingsQuicPolicy4SboxTip =>
        IsZh ? "全部允许：直连和代理均允许 UDP 443；仅直连允许：直连允许、代理拒绝 UDP 443；全部拒绝：直连和代理均拒绝 UDP 443"
             : "Allow All: allow UDP 443 on direct & proxy; Direct Only: allow on direct, reject on proxy; Reject All: reject UDP 443 on both";

    public static IReadOnlyList<string> QuicPolicyOptions =>
        IsZh ? ["全部允许", "仅直连允许", "全部拒绝"]
             : ["Allow All", "Direct Only", "Reject All"];

    public static int QuicPolicyToIndex(string? policy) => policy switch
    {
        Global.SingboxQuicPolicyAllowAll => 0,
        Global.SingboxQuicPolicyRejectAll => 2,
        _ => 1,
    };

    public static string IndexToQuicPolicy(int index) => index switch
    {
        0 => Global.SingboxQuicPolicyAllowAll,
        2 => Global.SingboxQuicPolicyRejectAll,
        _ => Global.SingboxQuicPolicyDirectOnly,
    };
}
