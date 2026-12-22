using System;
using System.IO;
using System.Linq;
static class WorkflowTests {
    static void Require(bool ok){if(!ok) throw new Exception("Workflow assertion failed");}
    public static void Run(string temp) {
        foreach(string pattern in new[]{@"Explorer\MAYUNDO","MAYUNDO"}){
            string root=Directory.CreateDirectory(Path.Combine(temp,Guid.NewGuid().ToString("N"))).FullName;
            string home=Directory.CreateDirectory(Path.Combine(temp,Guid.NewGuid().ToString("N"))).FullName;
            string source=Directory.CreateDirectory(Path.Combine(root,pattern,"Photos")).FullName;
            string photo=Path.Combine(source,"one.jpg");
            File.WriteAllText(photo,"fixture");
            File.SetAttributes(photo,FileAttributes.Hidden);
            string conflict=Path.Combine(root,"Photos");
            File.WriteAllText(conflict,"keep");
            try {Recovery.CopyAndMove(root,home,delegate{},delegate{});throw new Exception("Conflict ignored");}catch(IOException){}
            Require(File.ReadAllText(conflict)=="keep" && File.Exists(photo));
            File.Move(conflict,Path.Combine(root,"prior.txt"));
            string block=Path.Combine(source,"unverified.exe");
            File.WriteAllText(block,"inert");
            try {Recovery.CopyAndMove(root,home,delegate{},delegate{});throw new Exception("Executable accepted");}catch(IOException){}
            File.Move(block,Path.Combine(root,"excluded.fixture"));
            Require(Recovery.CopyAndMove(root,home,delegate{},delegate{})==1);
            var restored=Path.Combine(root,"Photos","one.jpg");
            Require(File.ReadAllText(restored)=="fixture" && (File.GetAttributes(restored)&FileAttributes.Hidden)!=0);
            Require(Directory.GetFiles(home,"one.jpg",SearchOption.AllDirectories).Length==1);
            Require(!Directory.Exists(Path.Combine(root,pattern)));
        }
        var hit=new Hit {Hash=new string('A',64),Kind="Unknown",Path="private",Indicators="test.invalid"};
        var payload=Review.Payload(new[]{hit},"drive","detected");
        Require(Review.Valid(payload) && !payload.Contains("private"));
        Require(!Review.Valid(payload.Replace("test.invalid","test.invalid/private")));
        Require(!Review.Valid(payload.Replace("version","username")));
        Require(Protection.Matches("Helper","wscript.exe \"C:\\test\\profile.js\"",@"C:\test\profile.js"));
        Require(!Protection.Matches("Helper","wscript.exe other.js",@"C:\test\profile.js"));
        Require(!Protection.Matches("GPLControl",@"C:\elsewhere\GPLControl.exe",@"C:\test\GPLControl.exe"));
        var matched=Review.Payload(new[]{hit},"drive","detected",new[]{"time DNS query test.invalid","time Sysmon connection test.invalid","time DNS query secret.invalid"});
        Require(Review.Valid(matched) && matched.Contains("dns+connection") && !matched.Contains("secret.invalid"));
        Require(!Review.Valid(matched.Replace("dns+connection","invalid")));
        int sent=0;
        Action<string> transport=s=>{Require(s==payload);sent++;};
        Require(!Review.Submit(payload,s=>false,transport).GetAwaiter().GetResult() && sent==0);
        Require(Review.Submit(payload,s=>s==payload,transport).GetAwaiter().GetResult() && sent==1);
        Require(!Review.Submit(payload,s=>false,transport).GetAwaiter().GetResult() && sent==1);
        Require(!Review.Submit("{}",s=>true,transport).GetAwaiter().GetResult() && sent==1);
        Console.WriteLine("Consent and native workflow tests passed");
    }
}


