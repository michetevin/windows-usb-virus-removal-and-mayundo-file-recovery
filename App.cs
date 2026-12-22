using System;
using System.IO;
using System.Linq;
using System.Drawing;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Management;

class Guard : Form {
    static readonly string home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"MayundoGuard");
    static readonly string vault=Path.Combine(home,"Vault");
    readonly FlowLayoutPanel bar=new FlowLayoutPanel {Dock=DockStyle.Top,Height=128,Padding=new Padding(8)};
    readonly ListView rows=new ListView {Dock=DockStyle.Fill,View=View.Details,FullRowSelect=true,MultiSelect=false,HideSelection=false};
    readonly TextBox details=new TextBox {Multiline=true,ReadOnly=true,Dock=DockStyle.Bottom,Height=165,ScrollBars=ScrollBars.Both,WordWrap=false};
    readonly Label status=new Label {Dock=DockStyle.Bottom,Height=36,Padding=new Padding(6)};
    readonly CheckBox watch=new CheckBox {Text="Monitor USB",AutoSize=true,Margin=new Padding(10)};
    readonly Timer timer=new Timer {Interval=3000};
    HashSet<string> seen=new HashSet<string>();
    bool busy;
    string root, report, reviewFile;
    bool working;
    List<Hit> current=new List<Hit>();
    string volume;
    bool canRestore;
    [STAThread] static void Main() {
        Application.EnableVisualStyles();
        Application.Run(new Guard());
    }
    bool Ask(string message) {
        return MessageBox.Show(this,message,"GLP Removal",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
    }
    void Button(string title,Action act) {
        var b=new Button {Text=title,AutoSize=true,Height=32};
        b.Click+=delegate { try {act();} catch {MessageBox.Show("Operation failed. Check local paths, access and file size. Existing files cannot be overwritten.");} };
        bar.Controls.Add(b);
    }
    public Guard() {
        Text="GLP Removal   /   Offline USB inspection   /   0.4.1 beta";
        Font=new Font("Segoe UI",10); ClientSize=new Size(1080,660); MinimumSize=new Size(780,510);
        Controls.AddRange(new Control[]{rows,details,status,bar});
        rows.Columns.Add("Evidence",110); rows.Columns.Add("Finding",265); rows.Columns.Add("Location (local only)",370); rows.Columns.Add("Static hosts",220);
        Button("Check PC",delegate {Scan(null);});
        Button("Scan drive or folder",delegate {using(var d=new FolderBrowserDialog{ShowNewFolderButton=false}) if(d.ShowDialog()==DialogResult.OK) Scan(d.SelectedPath);});
        bar.Controls.Add(watch);
        Button("Clean and restore",Clean);
        Button("Review & send",Send);
        Button("Windows Security",delegate {System.Diagnostics.Process.Start("windowsdefender://threat");});
        Button("Local reports",delegate { Directory.CreateDirectory(home);System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo { FileName=home, UseShellExecute=true }); });
        Button("Back up document",Backup);
        Button("Recover inert copy",Restore);
        Button("Export report",delegate {
            if(report==null) return;
            using(var d=new SaveFileDialog {Filter="Text report|*.txt",FileName=Path.GetFileName(report)})
                if(d.ShowDialog()==DialogResult.OK) Vault.Backup(report,d.FileName);
        });
        status.Text="Scan only with permission. Each scan saves a local report in %LOCALAPPDATA%\\MayundoGuard.";
        details.Text="Check PC inspects selected startup locations. Select a drive for a read-only scan.\r\nReview findings can be harmless. Only exact matches qualify for quarantine.\r\nHistory checks use existing local events. A matching host does not identify the requesting program.";
        watch.CheckedChanged+=delegate {seen.Clear();timer.Enabled=watch.Checked;if(!working) status.Text=watch.Checked?"Monitoring. Each new drive needs consent.":"Monitoring stopped.";};
        Shown+=delegate {
            if(Ask("Check this PC for MAYUNDO and GPLControl startup files and save a local report? Choose No for USB monitoring only.")) Scan(null);
            watch.Checked=true;
        };
        timer.Tick+=async delegate {
            if(busy || working || !bar.Enabled || !Enabled) return;
            busy=true;
            try {
                var devices=await Task.Run(()=>Drives());
                if(!bar.Enabled || IsDisposed || working) {busy=false;return;}
                seen.IntersectWith(devices);
                foreach(string drive in devices) {
                    if(!watch.Checked || !seen.Add(drive)) continue;
                    if(Ask("Scan "+drive+" and save a local report? Only approve drives you have permission to inspect.")) {
                        busy=false; Scan(drive); return;
                    }
                }
            } catch {status.Text="Drive detection unavailable. Use manual scan.";}
            busy=false;
        };
        FormClosing+=delegate(object sender,FormClosingEventArgs e){if(!bar.Enabled || working) e.Cancel=true;};
    }
    internal static HashSet<string> Drives() {
        var result=new HashSet<string>();
        foreach(var d in DriveInfo.GetDrives()) if(d.DriveType==DriveType.Removable && d.IsReady) result.Add(d.Name);
        try {
            using(var q=new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage","SELECT Number FROM MSFT_Disk WHERE BusType=7"))
            foreach(ManagementObject disk in q.Get())
            using(var p=new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage","SELECT DriveLetter FROM MSFT_Partition WHERE DiskNumber="+disk["Number"]))
            foreach(ManagementObject part in p.Get()) {
                string letter=Convert.ToString(part["DriveLetter"]);
                if(letter.Length==1 && Char.IsLetter(letter[0]) && new DriveInfo(letter).IsReady) result.Add(letter+@":\");
            }
        } catch { /* Manual selection remains available for fixed disks. */ }
        return result;
    }
    public static string Summary(Hit h) {
        return (h.Confirmed?"EXACT ":"REVIEW ")+h.Kind+" SHA256="+h.Hash+" static_hosts="+h.Indicators;
    }
    void Log(string line) {
        string entry=DateTime.UtcNow.ToString("o")+"  "+line+Environment.NewLine;
        File.AppendAllText(report,entry);
        details.AppendText(entry);
    }
    List<string> evidenceEvents=new List<string>();
    void SaveReview(string outcome) {
        if(current.Count==0 && reviewFile==null) return;
        if(reviewFile==null) reviewFile=Path.ChangeExtension(report,"review.json");
        File.WriteAllText(reviewFile,Review.Payload(current,root==null?"pc":"drive",outcome,evidenceEvents),new System.Text.UTF8Encoding(false));
    }
    async void Scan(string path) {
        if(!bar.Enabled || working) return;
        working=true; bar.Enabled=false; root=path; reviewFile=null; volume=null;canRestore=false;
        rows.Items.Clear(); details.Clear(); report=null; current.Clear();
        status.Text="Inspecting files as data. Keep the drive connected.";
        bool prompt=false;
        try {
            Directory.CreateDirectory(home);
            report=Path.Combine(home,DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N")+".txt");
            Log(path==null?"PC startup inspection":"Drive or folder "+Path.GetPathRoot(path));
            if(path!=null && String.Equals(path,Path.GetPathRoot(path),StringComparison.OrdinalIgnoreCase) && Drives().Contains(path))
                volume=Recovery.Volume(path);
            var notes=new List<string>();
            current=await Task.Run(()=>path==null?Scanner.Host(notes.Add):Scanner.Scan(path,notes.Add));
            if(volume!=null && Recovery.Volume(root)!=volume) throw new IOException();
            foreach(string note in notes) Log(note);
            ShowHits(current);
            var events=await Task.Run(()=>History.Read(current.SelectMany(h=>h.Indicators.Split(','))).ToList());
            evidenceEvents=events;
            foreach(string line in events) Log(line);
            canRestore=volume!=null && Recovery.Locate(root)!=null && new[]{"FAT32","exFAT"}.Contains(new DriveInfo(root).DriveFormat);
            status.Text=current.Count+" findings, "+current.Count(h=>h.Confirmed)+" exact matches. "+notes.Count+" coverage warnings.";
            Log(status.Text);
            SaveReview("detected");
            prompt=current.Any(x=>x.Confirmed)||canRestore;
        } catch {status.Text="Incomplete scan or report. Check drive and permissions.";report=null;}
        finally {working=false;busy=false;bar.Enabled=true;}
        if(prompt) Clean();
    }
    void ShowHits(List<Hit> hits) {
        rows.Items.Clear();
        foreach(var h in hits) {
            rows.Items.Add(new ListViewItem(new[]{h.Confirmed?"EXACT":"Review",h.Kind,h.Path,h.Indicators}){Tag=h});
            Log(Summary(h));
            if(h.Indicators.Length>0) Log("Static hosts may include XML namespaces. A URL does not prove contact.");
        }
    }
    async void Clean() {
        if(working) return;
        var matches=current.Where(h=>h.Confirmed && Scanner.Known(h.Hash)).ToList();
        if(report==null || (matches.Count==0 && !canRestore)){MessageBox.Show("Run Check PC or scan a USB drive. Only exact malware or supported recovery folders are eligible.");return;}
        working=true;bar.Enabled=false;
        try {
            var text="Target: "+(root??"This PC")+"\n";
            if(matches.Count>0) text+="Quarantine "+matches.Count+" exact matches in the encrypted local vault and remove originals. Defender cleanup will be requested only for a sole matching Packunwan alert.\n"+
                String.Join("\n",matches.Take(6).Select(x=>x.Path))+(matches.Count>6?"\nSee scan list for remaining matches.":"")+"\n"+
                (root==null?"Back up and remove directly matching Helper or GPLControl startup commands.\n":"");
            if(canRestore) text+="Make a private verified backup in LocalAppData, move MAYUNDO contents to the drive root without overwriting, verify and remove empty wrappers. Keep this drive connected.\n";
            if(matches.Count>6) text+="\nReview the complete list before approval. Choose No to return to it.\n";
            if(!Ask(text+"\nContinue and rescan? Nothing will be uploaded.")) return;
            Log("Cleanup approved. Exact matches: "+matches.Count+". Recovery: "+canRestore);
            status.Text="Cleaning confirmed files. Do not unplug.";
            foreach(var h in matches) {
                if(volume!=null && volume!=Recovery.Volume(root)) throw new IOException();
                var saved=await Task.Run(()=>Vault.Quarantine(h.Path,h.Hash,vault));
                Log("Quarantined "+h.Hash+" vault="+Path.GetFileName(saved));
                if(root==null) await Task.Run(()=>Protection.Startup(h.Path,home));
                Log(await Task.Run(()=>Protection.Defender(h.Path)));
            }
            if(canRestore) {
                status.Text="Checking recovery inventory...";
                Action<string> update=s=>BeginInvoke(new Action(()=>status.Text=s));
                int count=await Task.Run(()=>Recovery.Run(root,volume,home,update));
                Log("Restored and SHA-256 verified "+count+" files. Local backup retained.");
            }
            SaveReview("processed");
            Log("Local cleanup finished. Check the following rescan for unresolved items.");
        } catch {
            try {Log("Action incomplete. Check local backups and vault before retrying. No overwrite permitted.");SaveReview("incomplete");} catch {}
            MessageBox.Show("Cleanup stopped. Check for file locks, conflicting names, unsupported types or incomplete access. Keep both copies. Review the rescan.");
        } finally {
            // A declined confirmation returns before the rescan.
            working=false;bar.Enabled=true;
        }
        working=true;bar.Enabled=false;
        try {
            status.Text="Rescanning. Keep the drive connected.";
            if(volume!=null && Recovery.Volume(root)!=volume) throw new IOException();
            var notes=new List<string>();
            var after=await Task.Run(()=>root==null?Scanner.Host(notes.Add):Scanner.Scan(root,notes.Add));
            if(volume!=null && Recovery.Volume(root)!=volume) throw new IOException();
            Log("Rescan");ShowHits(after);
            foreach(var note in notes) Log(note);
            current=after;canRestore=false;
            status.Text="Rescan: "+after.Count(h=>h.Confirmed)+" exact, "+after.Count(h=>!h.Confirmed)+" review, "+notes.Count+" warnings. See log.";
            Log(status.Text);
        } catch {status.Text="Rescan incomplete. Check the drive and scan again.";report=null;current.Clear();canRestore=false;}
        finally {working=false;bar.Enabled=true;}
    }
    async void Send() {
        if(working)return;
        working=true;bar.Enabled=false;
        try {
            using(var f=new OpenFileDialog {InitialDirectory=home,Filter="Local review summaries|*.review.json",DereferenceLinks=false}){
                if(reviewFile!=null) f.FileName=reviewFile;
                if(f.ShowDialog(this)!=DialogResult.OK)return;
                string path=f.FileName;
                if(!String.Equals(Path.GetDirectoryName(path),home,StringComparison.OrdinalIgnoreCase) ||
                   !path.EndsWith(".review.json",StringComparison.OrdinalIgnoreCase) || new FileInfo(path).Length>24000 ||
                   (File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new IOException();
                string body=File.ReadAllText(path);
                if(!Review.Valid(body)) throw new IOException();
                if(!await Review.RequestApproval(this,body)){status.Text="Kept local. Nothing sent.";return;}
                status.Text="Report accepted by glp-removal.innova.bi.";
            }
        } catch {status.Text="Delivery unconfirmed. Local report retained. No automatic retry.";MessageBox.Show(status.Text);}
        finally {working=false;bar.Enabled=true;}
    }
    void Backup() {
        using(var f=new OpenFileDialog {Filter="Documents|*.pdf;*.txt;*.docx;*.xlsx;*.pptx;*.odt",DereferenceLinks=false})
        using(var d=new SaveFileDialog {Filter="Inert backup|*.backup",DefaultExt="backup"}) {
            if(f.ShowDialog()!=DialogResult.OK || !Ask("Have you verified this document and scanned it with Defender? Choose a separate trusted disk. The copy is byte-verified only.")) return;
            d.FileName=Path.GetFileName(f.FileName)+".backup";
            if(d.ShowDialog()!=DialogResult.OK || !d.FileName.EndsWith(".backup",StringComparison.OrdinalIgnoreCase)) return;
            if(Path.GetPathRoot(f.FileName)==Path.GetPathRoot(d.FileName)) throw new IOException();
            Vault.Backup(f.FileName,d.FileName); MessageBox.Show("Backup verified.");
        }
    }
    void Restore() {
        using(var f=new OpenFileDialog {InitialDirectory=vault,Filter="Quarantine|*.mgq",DereferenceLinks=false})
        using(var d=new SaveFileDialog {Filter="Disabled copy|*.disabled",FileName="sample.disabled"}) {
            if(f.ShowDialog()==DialogResult.OK && d.ShowDialog()==DialogResult.OK && Ask("Recover potentially malicious bytes? Keep the .disabled extension. Never run the copy.")) {
                Vault.Restore(f.FileName,d.FileName); MessageBox.Show("Recovered. The vault copy remains.");
            }
        }
    }
}









