using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using System.Web.Script.Serialization;

static class Review {
    const string Endpoint="https://glp-removal.innova.bi/api/v1/reports";
    public static string Payload(IEnumerable<Hit> hits,string type,string outcome,IEnumerable<string> history=null) {
        var events=(history??Enumerable.Empty<string>()).ToArray();
        Func<string,string> signal=host=>{
            bool dns=events.Any(x=>x.EndsWith(" DNS query "+host) || x.EndsWith(" DNS completion "+host) || x.EndsWith(" Sysmon DNS "+host));
            bool conn=events.Any(x=>x.EndsWith(" Sysmon connection "+host));
            return dns?(conn?"dns+connection":"dns"):(conn?"connection":"static");
        };
        var evidence=hits.Where(h=>h.Confirmed || !String.IsNullOrEmpty(h.Indicators))
            .Take(16).Select(h=>new {
                family=h.Confirmed && Scanner.Known(h.Hash)?(h.Kind=="MAYUNDO script"?"MAYUNDO":"GPLControl"):"review",
                sha256=Regex.IsMatch(h.Hash??"","^[A-Fa-f0-9]{64}$")?h.Hash.ToUpperInvariant():"",
                hosts=(h.Indicators??"").Split(',').Where(x=>Regex.IsMatch(x,@"^[a-z0-9.-]{3,253}$")).Distinct().Take(4).ToArray()
            }).ToArray();
        return new JavaScriptSerializer().Serialize(new {version=2,scope=type,utc=DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),outcome=outcome,evidence=evidence.Select(h=>new {h.family,h.sha256,h.hosts,signals=h.hosts.Select(signal).ToArray()}).ToArray()});
    }
    public static bool Valid(string json) {
        if(String.IsNullOrEmpty(json) || json.Length>24000 || Regex.IsMatch(json,@"[^\x20-\x7e]")) return false;
        try {
            var serializer=new JavaScriptSerializer {RecursionLimit=6};
            var obj=serializer.Deserialize<Dictionary<string,object>>(json);
            bool v2=Object.Equals(obj["version"],2);
            if(obj.Count!=5 || (!v2 && !Object.Equals(obj["version"],1)) ||
               !new[]{"pc","drive"}.Contains((string)obj["scope"]) ||
               !new[]{"detected","processed","incomplete"}.Contains((string)obj["outcome"]) ||
               !Regex.IsMatch((string)obj["utc"],@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")) return false;
            var list=(System.Collections.IList)obj["evidence"];
            if(list.Count>16) return false;
            foreach(Dictionary<string,object> item in list) {
                if(item.Count!=(v2?4:3) || !new[]{"MAYUNDO","GPLControl","review"}.Contains((string)item["family"]) ||
                   !Regex.IsMatch((string)item["sha256"],@"^[A-F0-9]{64}$"))return false;
                var hosts=(System.Collections.IList)item["hosts"];
                if(hosts.Count>4)return false;
                if(v2){
                    var flags=(System.Collections.IList)item["signals"];
                    if(flags.Count!=hosts.Count)return false;
                    foreach(string v in flags) if(!new[]{"static","dns","connection","dns+connection"}.Contains(v)) return false;
                }
                foreach(string s in hosts) if(!Regex.IsMatch(s,@"^[a-z0-9.-]{3,253}$")) return false;
            }
            return serializer.Serialize(obj)==json;
        } catch {return false;}
    }
    static bool Confirm(Form parent,string payload) {
        using(var f=new Form {Text="Review before sending",Width=720,Height=470,StartPosition=FormStartPosition.CenterParent,MinimizeBox=false}){
            var note=new Label {Dock=DockStyle.Top,Height=145,Text="Send only the text below to "+Endpoint+"?\r\nInnova keeps this summary for 30 days. Includes hostnames and matching DNS or connection flags. The server also sees your IP address. No files, file paths, user names or raw DNS logs are attached. Cancel keeps it local.",Padding=new Padding(10)};
            var body=new TextBox {Dock=DockStyle.Fill,Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,Text=payload};
            var buttons=new FlowLayoutPanel {Dock=DockStyle.Bottom,Height=52};
            var cancel=new Button {Text="Keep local",AutoSize=true,DialogResult=DialogResult.Cancel};
            var send=new Button {Text="Send this report once",AutoSize=true,DialogResult=DialogResult.Yes};
            buttons.Controls.AddRange(new Control[]{cancel,send});
            f.Controls.AddRange(new Control[]{body,note,buttons});
            f.CancelButton=cancel; f.AcceptButton=cancel; f.ActiveControl=cancel;
            return f.ShowDialog(parent)==DialogResult.Yes;
        }
    }
    internal static async System.Threading.Tasks.Task<bool> Submit(string payload,Func<string,bool> confirm,Action<string> transport) {
        if(!Valid(payload) || !confirm(payload)) return false;
        await System.Threading.Tasks.Task.Run(()=>transport(payload));
        return true;
    }
    public static System.Threading.Tasks.Task<bool> RequestApproval(Form parent,string payload) {
        return Submit(payload,s=>Confirm(parent,s),Send);
    }
    static void Send(string payload) {
        var data=Encoding.UTF8.GetBytes(payload);
        var r=(HttpWebRequest)WebRequest.Create(Endpoint);
        r.Headers["X-MayundoGuard-Consent"]="reviewed-once-v1";
        r.AllowAutoRedirect=false; r.UseDefaultCredentials=false;r.Method="POST";r.ContentType="application/json";
        r.Timeout=12000;r.ReadWriteTimeout=12000;r.ContentLength=data.Length;r.KeepAlive=false;
        using(var stream=r.GetRequestStream()) stream.Write(data,0,data.Length);
        using(var response=(HttpWebResponse)r.GetResponse())
            if(response.StatusCode!=HttpStatusCode.Created) throw new IOException("Unconfirmed delivery.");
    }
}






