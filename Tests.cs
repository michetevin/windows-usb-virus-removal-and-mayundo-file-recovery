using System;
using System.Linq;
using System.IO;
class TestRunner {
    [STAThread] static void Main() {
        var dir=Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString("N"))).FullName;
        File.WriteAllText(Path.Combine(dir,"start.js"),"// inert wscript.shell https://example.invalid/private?token=secret https://user:password@private.invalid/");
        File.WriteAllText(Path.Combine(dir,"fake.lnk"),"inert wscript text");
        File.WriteAllText(Path.Combine(dir,"doc.txt"),"unrelated");
        var hits=Scanner.Scan(dir,s=>{throw new Exception(s);});
        if(hits.Count!=2 || hits.Any(h=>h.Confirmed) || !hits.Any(h=>h.Indicators=="example.invalid")) throw new Exception("Detection");
        var report=String.Join("\n",hits.Select(Guard.Summary));
        if(report.Contains("private") || report.Contains("secret") || report.Contains(dir) || report.Contains("password")) throw new Exception("Privacy");
        var recovery=Directory.CreateDirectory(Path.Combine(dir,"Explorer","MAYUNDO")).FullName;
        File.WriteAllText(Path.Combine(recovery,"note.txt"),"document");
        var folder=Scanner.Scan(dir,null).Single(h=>h.Path==recovery);
        if(folder.Confirmed || !folder.Kind.StartsWith("Explorer/MAYUNDO")) throw new Exception("Recovery folder classification");
        WorkflowTests.Run(dir); VaultTests.Run(dir);
        using(var app=new Guard()) { if(app.Controls.Count<4) throw new Exception("UI"); }
        foreach(var s in History.Read(new[]{"example.invalid"})) Console.WriteLine(s);
        Console.WriteLine("Inert tests passed");
    }
}



