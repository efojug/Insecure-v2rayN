namespace ServiceLib.Services.CoreConfig;

public partial class CoreConfigSingboxService
{
    private void GenInbounds()
    {
        try
        {
            var listen = "0.0.0.0";
            var listenPort = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
            var isUsingLocalMixedPort = _node.Address == Global.Loopback && _node.Port == listenPort;
            _coreConfig.inbounds = [];

            if (!context.IsTunEnabled || !isUsingLocalMixedPort)
            {
                var inbound = new Inbound4Sbox()
                {
                    type = nameof(EInboundProtocol.mixed),
                    tag = nameof(EInboundProtocol.socks),
                    listen = Global.Loopback,
                };
                _coreConfig.inbounds.Add(inbound);

                var inboundConf = _config.Inbound.First();
                inbound.listen_port = listenPort;

                if (inboundConf.SecondLocalPortEnabled)
                {
                    var inbound2 = BuildInbound(inbound, EInboundProtocol.socks2, true);
                    _coreConfig.inbounds.Add(inbound2);
                }

                if (inboundConf.AllowLANConn)
                {
                    if (inboundConf.NewPort4LAN)
                    {
                        var inbound3 = BuildInbound(inbound, EInboundProtocol.socks3, true);
                        inbound3.listen = listen;
                        _coreConfig.inbounds.Add(inbound3);

                        //auth
                        if (inboundConf.User.IsNotEmpty() && inboundConf.Pass.IsNotEmpty())
                        {
                            inbound3.users = new() { new() { username = inboundConf.User, password = inboundConf.Pass } };
                        }
                    }
                    else
                    {
                        inbound.listen = listen;
                    }
                }
            }

            if (context.IsTunEnabled)
            {
                var tunInbound = JsonUtils.Deserialize<Inbound4Sbox>(EmbedUtils.GetEmbedText(Global.TunSingboxInboundFileName)) ?? new Inbound4Sbox();
                var tunMtu = _config.TunModeItem.Mtu;
                if (tunMtu is not (>= 576 and <= 65536))
                {
                    tunMtu = Global.TunMtus.First();
                }
                tunInbound.interface_name = context.IsMacOS ? null : "singbox_tun";
                tunInbound.mtu = tunMtu;
                tunInbound.auto_route = _config.TunModeItem.AutoRoute;
                tunInbound.strict_route = _config.TunModeItem.StrictRoute;
                tunInbound.dns_mode = _config.TunModeItem.DnsMode == Global.TunDnsModeDefault
                    ? null
                    : _config.TunModeItem.DnsMode.NullIfEmpty();

                var enableIpv6 = context.LinuxTunOptions?.DualStack ?? (_config.TunModeItem.EnableIPv6Address == true);
                if (context.LinuxTunOptions is { TunAddresses.Count: > 0 } linuxAddrOpts)
                {
                    tunInbound.address = linuxAddrOpts.TunAddresses.ToList();
                }
                else
                {
                    var address = _config.TunModeItem.IPv4Address.NullIfEmpty() ?? Global.TunIPv4Address.First();
                    tunInbound.address = [address];
                    if (enableIpv6)
                    {
                        var address6 = _config.TunModeItem.IPv6Address.NullIfEmpty() ?? Global.TunIPv6Address.First();
                        tunInbound.address.Add(address6);
                    }
                }
                tunInbound.route_exclude_address = _config.TunModeItem.RouteExcludeAddress?.ToList();
                if (context.LinuxTunOptions is { } linuxTun)
                {
                    tunInbound.interface_name = linuxTun.TunInterfaceName;
                    tunInbound.auto_route = true;
                    tunInbound.auto_redirect = true;
                    tunInbound.include_interface = linuxTun.IncludeInterface?.ToList();
                    tunInbound.include_mac_address = linuxTun.IncludeMacAddress?.ToList();
                    tunInbound.route_exclude_address_set = linuxTun.RouteExcludeAddressSet?.ToList();
                }

                _coreConfig.inbounds.Add(tunInbound);
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    private Inbound4Sbox BuildInbound(Inbound4Sbox inItem, EInboundProtocol protocol, bool bSocks)
    {
        var inbound = JsonUtils.DeepCopy(inItem);
        inbound.tag = protocol.ToString();
        inbound.listen_port = inItem.listen_port + (int)protocol;
        inbound.type = nameof(EInboundProtocol.mixed);
        return inbound;
    }
}
