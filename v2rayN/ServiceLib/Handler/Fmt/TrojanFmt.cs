namespace ServiceLib.Handler.Fmt;

public class TrojanFmt : BaseFmt
{
    private static readonly List<string> _insecureExportKeys = new() { "allowInsecure", "insecure" };
    private static readonly string[] _insecureImportKeys = ["allowInsecure", "insecure", "allow_insecure"];

    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;

        ProfileItem item = new()
        {
            ConfigType = EConfigType.Trojan
        };

        var url = Utils.TryUri(str);
        if (url == null)
        {
            return null;
        }

        item.Address = url.IdnHost;
        item.Port = url.Port;
        item.Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped);
        item.Password = Utils.UrlDecode(url.UserInfo);

        var query = Utils.ParseQueryString(url.Query);
        if (_insecureImportKeys.Any(q => GetQueryValue(query, q) is var v && (v == "1" || string.Equals(v, Global.StringTrue, StringComparison.OrdinalIgnoreCase))))
        {
            item.AllowInsecure = Global.StringTrue;
        }
        ResolveUriQuery(query, ref item);

        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var remark = string.Empty;
        if (item.Remarks.IsNotEmpty())
        {
            remark = "#" + Utils.UrlEncode(item.Remarks);
        }
        var dicQuery = new Dictionary<string, string>();
        if (item.GetAllowInsecure())
        {
            _insecureExportKeys.ForEach(q => dicQuery.Add(q, "1"));
        }
        ToUriQuery(item, null, ref dicQuery);

        return ToUri(EConfigType.Trojan, item.Address, item.Port, item.Password, dicQuery, remark);
    }
}
