using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

public class Hit {
    public string Path, Hash, Kind, Indicators = "";
    public bool Confirmed;
}

public static class Scanner {
    const string Script = "1c98dcb9fd0181016e50a12eba10a4c51202b6a9c977c0f70d083d7e9501fcec";
    const string Binary = "3F3E84744C41D44CE8EC2CBBB6E97B837B5EA9E18CADEE57781497AD23D80E09";
    const long MaxFile = 128L << 20;
    public static bool Known(string hash) {
        return Script.Equals(hash,StringComparison.OrdinalIgnoreCase) ||
               Binary.Equals(hash,StringComparison.OrdinalIgnoreCase);
    }
    static string Local(string input) {
        if (String.IsNullOrWhiteSpace(input) || !Regex.IsMatch(input,@"^[a-zA-Z]:[\\/]") || input.IndexOf(':',2)>=0)
            throw new IOException("Select an absolute local path.");
        string path = Path.GetFullPath(input);
        DriveType type = new DriveInfo(Path.GetPathRoot(path)).DriveType;
        if(type!=DriveType.Fixed && type!=DriveType.Removable && type!=DriveType.Ram)
            throw new IOException("Unsupported drive.");
        for(string p=path;p!=null;p=Path.GetDirectoryName(p))
            if(Skip(File.GetAttributes(p))) throw new IOException("Linked or offline path.");
        return path;
    }
    static bool Skip(FileAttributes a) {
        return ((int)a & (0x400 | 0x1000 | 0x40000 | 0x400000))!=0;
    }
    static string Digest(Stream stream) {
        if(stream.Length>MaxFile) throw new IOException("File exceeds scan limit.");
        stream.Position=0;
        using(var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
    }
    public static string Hash(string path) {
        using(var f=File.OpenRead(Local(path))) return Digest(f);
    }
    static bool Any(string text,params string[] terms) {
        foreach(string t in terms) if(text.Contains(t)) return true;
        return false;
    }
    static string Decode(Stream stream) {
        byte[] bytes=new byte[Math.Min(524288L,stream.Length)];
        int count=0,n;
        while(count<bytes.Length && (n=stream.Read(bytes,count,bytes.Length-count))>0) count+=n;
        return Encoding.ASCII.GetString(bytes,0,count).Replace("\0","").ToLowerInvariant();
    }
    // Skip credentials and retain only hostnames from flagged content.
    static string Endpoints(string text) {
        var hosts=new List<string>();
        foreach(Match match in Regex.Matches(text,@"https?://([a-z0-9.-]{3,253})(?=(:[0-9]{1,5})?[/\s""'?#]|(:[0-9]{1,5})?$)")) {
            string host=match.Groups[1].Value.TrimEnd('.');
            if(host.IndexOf('.')<1 || Uri.CheckHostName(host)==UriHostNameType.Unknown || hosts.Contains(host)) continue;
            hosts.Add(host);
            if(hosts.Count==16) break;
        }
        return String.Join(",",hosts);
    }
    static bool Launcher(string s) {
        return Any(s,"wscript","cscript","mshta","powershell","pwsh.exe","rundll32","regsvr32","cmd.exe","cmd /c","gplcontrol.exe");
    }
    static bool Suspicious(string s) {
        return Any(s,"gplcontrol.exe","-encodedcommand","frombase64string","downloadstring(","downloadfile("," -enc ","invoke-expression") ||
            (Any(s,"wscript.shell","activexobject","scripting.filesystemobject","createobject(","start-process","cmd /c","cmd.exe") &&
             Any(s,".createshortcut","xmlhttp","adodb.stream","currentversion\\run","\\startup","attrib +","http://","https://","getdrive","%temp%","%appdata%")) ||
            (Any(s,"eval(","function(") && Any(s,"fromcharcode","unescape(","atob("));
    }
    sealed class Session {
        public List<Hit> Hits=new List<Hit>();
        readonly Action<string> warn;
        readonly HashSet<string> sent=new HashSet<string>();
        long left=8L<<30;
        int entries=100000;
        public Session(Action<string> warning) { warn=warning; }
        public void Warn(string s) { if(warn!=null && sent.Add(s)) warn(s); }
        bool Full() {
            if(entries>0 && Hits.Count<2000) return false;
            Warn("Scan incomplete. Entry or finding limit reached.");
            return true;
        }
        public void Tree(string root) {
            try { Walk(Local(root),0); }
            catch(Exception) { Warn("A scan location was inaccessible or unsupported."); }
        }
        void Walk(string dir,int depth) {
            if(depth>64) { Warn("Deep folders skipped."); return; }
            try {
                foreach(string p in Directory.EnumerateFileSystemEntries(dir)) {
                    if(Full()) return;
                    entries--;
                    try {
                        var a=File.GetAttributes(p);
                        if(Skip(a)) { Warn("Linked or offline items skipped."); continue; }
                        if((a & FileAttributes.Directory)!=0) {
                            if(Path.GetFileName(p).Equals("MAYUNDO",StringComparison.OrdinalIgnoreCase))
                                Hits.Add(new Hit {Path=p,Hash="",Kind=Path.GetFileName(dir).Equals("Explorer",StringComparison.OrdinalIgnoreCase) ? "Explorer/MAYUNDO - preserve contents" : "MAYUNDO folder - review only"});
                            Walk(p,depth+1);
                        }
                        else Inspect(p,a);
                    } catch(Exception) { Warn("Some items could not be read."); }
                }
            } catch(Exception) { Warn("Some folders could not be enumerated."); }
        }
        public void Inspect(string p,FileAttributes a,bool targeted=false) {
            string name=Path.GetFileName(p).ToLowerInvariant();
            string ext=Path.GetExtension(name);
            bool script=ext.Length>1 && "|.js|.jse|.vbs|.vbe|.wsf|.wsh|.hta|.ps1|.bat|.cmd|.sct|".Contains("|"+ext+"|");
            bool link=ext==".lnk";
            bool named=targeted || name=="usb-explorer.exe" || name=="start.js" || name=="gplcontrol.exe" || name=="mayundo.js";
            using(var f=File.OpenRead(p)) {
                if(f.Length>MaxFile || f.Length>left) { Warn("File size or total hashing limit reached. Some files were skipped."); return; }
                left-=f.Length;
                string hash=Digest(f);
                bool known=Known(hash);
                if(!known && !script && !link && !named && name!="autorun.inf") return;
                f.Position=0;
                string s=Decode(f), kind=null;
                if(known) kind=Script.Equals(hash,StringComparison.OrdinalIgnoreCase) ? "MAYUNDO script" : "GPLControl executable";
                else if(named) kind="Suspicious filename";
                else if(link && (Launcher(s) || Any(s,".js",".vbs",".cmd",".bat",".ps1",".hta",".wsf"))) kind="Shortcut with command or script reference";
                else if(script && (Suspicious(s) || (a & (FileAttributes.Hidden | FileAttributes.System))!=0)) kind="Suspicious or hidden script";
                else if(name=="autorun.inf" && Any(s,"open=","shellexecute=")) kind="AutoRun launch command";
                if(kind!=null) Hits.Add(new Hit { Path=p,Hash=hash,Confirmed=known,Kind=kind,Indicators=(known || (script && Suspicious(s)) || (link && Launcher(s))) ? Endpoints(s) : "" });
            }
        }
    }
    public static List<Hit> Scan(string root,Action<string> warning) {
        var session=new Session(warning);
        session.Tree(root);
        return session.Hits;
    }

    static void Check(Session session,string folder,string relative) {
        if(String.IsNullOrEmpty(folder)) return;
        try {
            string path=Local(Path.Combine(folder,relative));
            session.Inspect(path,File.GetAttributes(path),true);
        } catch(FileNotFoundException) {} catch(DirectoryNotFoundException) {}
        catch(Exception) { session.Warn("A persistence file location could not be checked."); }
    }
    public static List<Hit> Host(Action<string> warning) {
        var session=new Session(warning);
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Check(session,local,@"Google\Chrome\User Data\profile.js");
        Check(session,local,@"Mozilla\Firefox\profile.js");
        Check(session,local,@"Microsoft\Windows\Explorer\profile.js");
        Check(session,Environment.GetEnvironmentVariable("TEMP"),"profile.js");
        Check(session,Environment.GetEnvironmentVariable("PUBLIC"),@"Libraries\GPLControl.exe");
        const string run=@"Software\Microsoft\Windows\CurrentVersion\Run";
        try {
            using(var key=Registry.CurrentUser.OpenSubKey(run,false)) {
                if(key!=null) foreach(string value in new[]{"Helper","GPLControl"}) {
                    if(!String.IsNullOrWhiteSpace(key.GetValue(value,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string))
                        session.Hits.Add(new Hit {Path=@"HKCU\"+run+@"\"+value,Hash="",Kind="Startup value name match"});
                }
            }
        } catch(Exception) { session.Warn("Current user startup values could not be checked."); }
        session.Tree(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        session.Tree(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        return session.Hits;
    }
}



