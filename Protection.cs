using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
static class Protection {
    const string Run=@"Software\Microsoft\Windows\CurrentVersion\Run";
    // Only a plain path or the observed script launcher is eligible.
    internal static bool Matches(string name,string value,string path) {
        if(String.IsNullOrEmpty(value)) return false;
        string quoted="\""+path+"\"";
        if(name=="GPLControl" && Path.GetFileName(path).Equals("GPLControl.exe",StringComparison.OrdinalIgnoreCase))
            return new[]{path,quoted}.Contains(value,StringComparer.OrdinalIgnoreCase);
        return name=="Helper" && Path.GetFileName(path).Equals("profile.js",StringComparison.OrdinalIgnoreCase)
            && new[]{"wscript.exe "+quoted,"wscript "+quoted}.Contains(value,StringComparer.OrdinalIgnoreCase);
    }
    public static void Startup(string path,string home) {
        using(var key=Registry.CurrentUser.OpenSubKey(Run,true)){
            if(key==null) return;
            foreach(string n in new[]{"GPLControl","Helper"}){
                var v=key.GetValue(n,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                if(!Matches(n,v,path) || key.GetValueKind(n)!=RegistryValueKind.String) continue;
                var bytes=Encoding.UTF8.GetBytes(n+"\n"+v);
                string file=Path.Combine(home,Guid.NewGuid().ToString("N")+".startup-dpapi");
                File.WriteAllBytes(file,ProtectedData.Protect(bytes,null,DataProtectionScope.CurrentUser));
                if(!bytes.SequenceEqual(ProtectedData.Unprotect(File.ReadAllBytes(file),null,DataProtectionScope.CurrentUser))) throw new IOException();
                if((string)key.GetValue(n)==v) key.DeleteValue(n);
            }
        }
    }
    const string NS=@"root\Microsoft\Windows\Defender";
    static ulong[] Active(){
        using(var search=new ManagementObjectSearcher(NS,"SELECT ThreatID FROM MSFT_MpThreat WHERE IsActive=TRUE"))
        using(var result=search.Get()) return result.Cast<ManagementObject>().Select(m=>Convert.ToUInt64(m["ThreatID"])).ToArray();
    }
    public static string Defender(string path) {
        try {
            var active=Active();
            if(active.Length==0) return "Defender reports no active threats.";
            if(active.Length!=1 || active[0]!=298189 || File.Exists(path)) return "Review active alerts in Windows Security.";
            using(var search=new ManagementObjectSearcher(NS,"SELECT Resources FROM MSFT_MpThreatDetection WHERE ThreatID=298189"))
            using(var result=search.Get()){
                var resources=result.Cast<ManagementObject>().SelectMany(m=>(string[])m["Resources"]??new string[0]).ToArray();
                if(resources.Length==0 || resources.Any(x=>!String.Equals(x,"file:_"+path,StringComparison.OrdinalIgnoreCase))) return "Other resources detected. Review Windows Security.";
            }
            // The Defender Remove method is global. Avoid it when a second alert is present.
            if(!Active().SequenceEqual(active)) return "Alerts changed. Review Windows Security.";
            using(var provider=new ManagementClass(NS,"MSFT_MpThreat",null)){
                try {provider.InvokeMethod("Remove",new object[0]);} catch(ManagementException){}
            }
            return Active().Length==0?"Defender reports no active threats.":"Defender alert remains. Open Windows Security.";
        } catch {return "Defender status unavailable. Check Windows Security.";}
    }
}
