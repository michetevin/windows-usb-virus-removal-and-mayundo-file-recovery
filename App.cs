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
    readonly FlowLayoutPanel bar=new FlowLayoutPanel {Dock=DockStyle.Top,Height=90,Padding=new Padding(8)};
    readonly ListView rows=new ListView {Dock=DockStyle.Fill,View=View.Details,FullRowSelect=true,MultiSelect=false,HideSelection=false};
    readonly TextBox details=new TextBox {Multiline=true,ReadOnly=true,Dock=DockStyle.Bottom,Height=165,ScrollBars=ScrollBars.Both,WordWrap=false};
    readonly Label status=new Label {Dock=DockStyle.Bottom,Height=36,Padding=new Padding(6)};
    readonly CheckBox watch=new CheckBox {Text="Monitor USB",AutoSize=true,Margin=new Padding(10)};
    readonly Timer timer=new Timer {Interval=3000};
    HashSet<string> seen=new HashSet<string>();
    bool busy;
    string root, report;
    [STAThread] static void Main() {
        Application.EnableVisualStyles();
        Application.Run(new Guard());
    }
    bool Ask(string message) {
        return MessageBox.Show(this,message,"MayundoGuard",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
    }
    void Button(string title,Action act) {
        var b=new Button {Text=title,AutoSize=true,Height=32};
        b.Click+=delegate { try {act();} catch {MessageBox.Show("Operation failed. Check local paths, access and file size. Existing files cannot be overwritten.");} };
        bar.Controls.Add(b);
    }
    public Guard() {
        Text="MayundoGuard   /   Offline USB inspection   /   0.2 beta";
        Font=new Font("Segoe UI",10); ClientSize=new Size(1000,590); MinimumSize=new Size(780,510);
        Controls.AddRange(new Control[]{rows,details,status,bar});
        rows.Columns.Add("Evidence",110); rows.Columns.Add("Finding",265); rows.Columns.Add("Location (local only)",370); rows.Columns.Add("Static hosts",220);
        Button("Check PC",delegate {Scan(null);});
        Button("Scan drive or folder",delegate {using(var d=new FolderBrowserDialog{ShowNewFolderButton=false}) if(d.ShowDialog()==DialogResult.OK) Scan(d.SelectedPath);});
        bar.Controls.Add(watch);
        Button("Quarantine selected",Quarantine);
        Button("Back up document",Backup);
        Button("Recover inert copy",Restore);
        Button("Export report",delegate {
            if(report==null) return;
            using(var d=new SaveFileDialog {Filter="Text report|*.txt",FileName=Path.GetFileName(report)})
                if(d.ShowDialog()==DialogResult.OK) Vault.Backup(report,d.FileName);
        });
        status.Text="Scan only with permission. Each scan saves a local report in %LOCALAPPDATA%\\MayundoGuard.";
        details.Text="Check PC inspects selected startup locations. Select a drive for a read-only scan.\r\nReview findings can be harmless. Only exact matches qualify for quarantine.\r\nHistory checks use existing local events. A matching host does not identify the requesting program.";
        watch.CheckedChanged+=delegate {seen.Clear();timer.Enabled=watch.Checked;status.Text=watch.Checked?"Monitoring. Each new drive needs consent.":"Monitoring stopped.";};
        timer.Tick+=async delegate {
            if(busy) return;
            busy=true;
            try {
                var devices=await Task.Run(()=>Drives());
                if(!bar.Enabled || IsDisposed) return;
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
        FormClosing+=delegate(object sender,FormClosingEventArgs e){if(busy && !bar.Enabled) e.Cancel=true;};
    }
    static HashSet<string> Drives() {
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
    async void Scan(string path) {
        if(!bar.Enabled) return;
        busy=true; bar.Enabled=false; root=path;
        rows.Items.Clear(); details.Clear(); report=null;
        status.Text="Inspecting files as data. Keep the drive connected.";
        try {
            Directory.CreateDirectory(home);
            report=Path.Combine(home,DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N")+".txt");
            Log(path==null?"PC startup inspection":"Drive or folder "+Path.GetPathRoot(path));
            var notes=new List<string>();
            var hits=await Task.Run(()=>path==null?Scanner.Host(notes.Add):Scanner.Scan(path,notes.Add));
            foreach(string note in notes) Log(note);
            foreach(var h in hits) {
                rows.Items.Add(new ListViewItem(new[]{h.Confirmed?"EXACT":"Review",h.Kind,h.Path,h.Indicators}){Tag=h});
                Log(Summary(h));
                if(h.Kind.StartsWith("Explorer/MAYUNDO")) Log("Keep the folder intact. Use the recovery guide after quarantine and rescan.");
                if(h.Indicators.Length>0) Log("Static hosts can include metadata such as XML namespaces. A URL does not prove contact.");
            }
            var events=await Task.Run(()=>History.Read(hits.SelectMany(h=>h.Indicators.Split(','))).ToList());
            foreach(string line in events) Log(line);
            status.Text=hits.Count+" findings, "+hits.Count(h=>h.Confirmed)+" exact matches. "+notes.Count+" coverage warnings. See report.";
            Log(status.Text);
        } catch {status.Text="Incomplete scan or report. Check drive and permissions.";report=null;}
        finally {busy=false;bar.Enabled=true;}
    }
    void Quarantine() {
        if(rows.SelectedItems.Count==0 || report==null) {MessageBox.Show("Select an exact match from a completed scan.");return;}
        var h=(Hit)rows.SelectedItems[0].Tag;
        if(!h.Confirmed || !Scanner.Known(h.Hash)) {MessageBox.Show("Review only. No exact match.");return;}
        if(!Ask("Save a verified encrypted copy, then remove this file and rescan?\n"+h.Path+"\n"+h.Hash+"\nOnly file contents are preserved. Recovery requires this Windows account.")) return;
        Log("Quarantine approved "+h.Hash);
        try {
            string saved=Vault.Quarantine(h.Path,h.Hash,vault);
            Log("Quarantined "+h.Hash+" vault="+Path.GetFileName(saved));
        } catch {Log("Quarantine or result logging failed. Inspect vault and rescan.");MessageBox.Show("Action incomplete. Check vault and results.");}
        Scan(root);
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


