using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml;

public static class History {
    public static IEnumerable<string> Read(IEnumerable<string> hosts) {
        var wanted=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count=0;
        if(hosts!=null) foreach(string host in hosts) {
            if(++count>4096) break;
            if(String.IsNullOrEmpty(host) || host.Length>254) continue;
            string value=host.TrimEnd('.').ToLowerInvariant();
            if(value.IndexOf('.')<0 && value.IndexOf(':')<0) continue;
            bool safe=true;
            foreach(char c in value)
                if(!(c>='a' && c<='z' || c>='0' && c<='9' || c=='.' || c=='-' || c==':')) safe=false;
            if(safe && Uri.CheckHostName(value)!=UriHostNameType.Unknown) wanted.Add(value);
        }
        var output=new List<string>();
        if(count>4096) output.Add("Indicator input limited to 4096 entries.");
        if(wanted.Count==0) {
            output.Add("No valid indicators available for history checks.");
            return output;
        }
        Search(output,wanted,"Microsoft-Windows-DNS-Client/Operational","DNS Client","3006 or EventID=3008");
        Search(output,wanted,"Microsoft-Windows-Sysmon/Operational","Sysmon","22 or EventID=3");
        return output;
    }
    static void Search(List<string> output,HashSet<string> wanted,string channel,string label,string ids) {
        int records=0,matches=0,skipped=0;
        var watch=Stopwatch.StartNew();
        try {
            using(var config=new EventLogConfiguration(channel)) {
                if(!config.IsEnabled) output.Add(label+" logging disabled. Checking retained events.");
            }
            var query=new EventLogQuery(channel,PathType.LogName,
                "*[System[(EventID="+ids+") and TimeCreated[timediff(@SystemTime) <= 604800000]]]");
            query.ReverseDirection=true;
            using(var reader=new EventLogReader(query)) {
                while(records<3000 && matches<100 && watch.ElapsedMilliseconds<4000) {
                    using(var record=reader.ReadEvent(TimeSpan.FromMilliseconds(500))) {
                        if(record==null) break;
                        records++;
                        try {
                            DateTime? time=record.TimeCreated;
                            if(!time.HasValue) { skipped++; continue; }
                            string xml=record.ToXml();
                            if(xml.Length>131072) { skipped++; continue; }
                            var doc=new XmlDocument();
                            doc.XmlResolver=null;
                            doc.LoadXml(xml);
                            bool connection=record.Id==3;
                            string kind=connection ? "Sysmon connection" :
                                record.Id==22 ? "Sysmon DNS" : record.Id==3006 ? "DNS query" : "DNS completion";
                            foreach(XmlNode field in doc.GetElementsByTagName("Data")) {
                                var name=field.Attributes["Name"];
                                if(name==null || (connection ? name.Value!="DestinationIp" && name.Value!="DestinationHostname" : name.Value!="QueryName")) continue;
                                string value=field.InnerText.TrimEnd('.').ToLowerInvariant();
                                if(!wanted.Contains(value)) continue;
                                output.Add(time.Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ",CultureInfo.InvariantCulture)+" "+kind+" "+value);
                                if(++matches>=100) break;
                            }
                        } catch(Exception) { skipped++; }
                    }
                }
            }
            output.Add(label+" (7 days) checked "+records+" events, "+matches+" matches, "+skipped+" skipped."+
                (records>=3000 || matches>=100 || watch.ElapsedMilliseconds>=4000 ? " Search limit reached." : ""));
        } catch(Exception) { output.Add(label+" log unavailable or access restricted. Search incomplete."); }
    }
}
