using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

// Watchdog for the two silent states that follow a transmitter/headset connection rebuild.
// Inputs are passive: the Windows endpoint peak meter and Swarm II's own log.
//  - Rebuild during playback ("UP TX 410"; headset silent while the transmitter sends):
//    EQ nudge through stealth_eq_nudge.py, the same preset writes Swarm makes.
//  - Transmitter not sending (idle-link "UP BT 320" reports during sustained playback, or
//    while audio is audible in the 90 s after a rebuild during playback; incident 5, 25 Sep):
//    Windows device-format toggle, which closes and reopens the USB playback stream.
//    The toggle can itself cause a rebuild, which the first rule then handles.
// No RACE register, firmware or sleep commands.
namespace StealthWatchdog {

[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorClass {}
[ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceEnumerator {
 [PreserveSig] int EnumAudioEndpoints(int dataFlow,uint stateMask,out IMMDeviceCollection devices);
 [PreserveSig] int GetDefaultAudioEndpoint(int dataFlow,int role,out IMMDevice device);
 [PreserveSig] int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id,out IMMDevice device);
}
[ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceCollection {
 [PreserveSig] int GetCount(out uint count);
 [PreserveSig] int Item(uint index,out IMMDevice device);
}
[ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDevice {
 [PreserveSig] int Activate(ref Guid iid,uint clsCtx,IntPtr activationParams,[MarshalAs(UnmanagedType.IUnknown)] out object iface);
 [PreserveSig] int OpenPropertyStore(uint access,out IPropertyStore store);
 [PreserveSig] int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
 [PreserveSig] int GetState(out uint state);
}
[StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid fmtid; public int pid; }
[StructLayout(LayoutKind.Sequential)] struct PropVariant { public ushort vt; public ushort r1,r2,r3; public IntPtr p1; public IntPtr p2; }
[ComImport, Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IPropertyStore {
 [PreserveSig] int GetCount(out uint count);
 [PreserveSig] int GetAt(uint index,out PropertyKey key);
 [PreserveSig] int GetValue(ref PropertyKey key,out PropVariant value);
}
[ComImport, Guid("C02216F6-8C67-4B5B-9D00-D008E73E0064"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioMeterInformation { [PreserveSig] int GetPeakValue(out float peak); }
[ComImport, Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioClient {
 [PreserveSig] int Initialize(int shareMode,uint flags,long duration,long period,IntPtr format,IntPtr session);
 [PreserveSig] int GetBufferSize(out uint frames);
 [PreserveSig] int GetStreamLatency(out long latency);
 [PreserveSig] int GetCurrentPadding(out uint padding);
 [PreserveSig] int IsFormatSupported(int shareMode,IntPtr format,out IntPtr closest);
}
// Undocumented but long-stable interface used by the Sound control panel (Windows 7-11).
// Only the vtable prefix up to SetDeviceFormat is declared.
[ComImport, Guid("870af99c-171d-4f9e-af0d-e63df40c2bc9")] class PolicyConfigClass {}
[ComImport, Guid("f8679f50-850a-41cf-9c72-430f290290c8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IPolicyConfig {
 [PreserveSig] int GetMixFormat([MarshalAs(UnmanagedType.LPWStr)] string id,out IntPtr format);
 [PreserveSig] int GetDeviceFormat([MarshalAs(UnmanagedType.LPWStr)] string id,[MarshalAs(UnmanagedType.Bool)] bool useDefault,out IntPtr format);
 [PreserveSig] int ResetDeviceFormat([MarshalAs(UnmanagedType.LPWStr)] string id);
 [PreserveSig] int SetDeviceFormat([MarshalAs(UnmanagedType.LPWStr)] string id,IntPtr endpointFormat,IntPtr mixFormat);
}

static class Native {
 [DllImport("ole32.dll")] public static extern int PropVariantClear(ref PropVariant pv);
}

public static class Endpoint {
 public const string KnownId="{0.0.0.00000000}.{9343231b-9d6b-4da1-865f-304fe63e9713}";
 const string NameFragment="Stealth 700";
 const uint Active=1;

 static IMMDeviceEnumerator NewEnumerator() { return (IMMDeviceEnumerator)(object)new MMDeviceEnumeratorClass(); }

 static string FriendlyName(IMMDevice device) {
  IPropertyStore store=null;
  try {
   if(device.OpenPropertyStore(0,out store)!=0) return null;
   var key=new PropertyKey{ fmtid=new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid=14 };
   PropVariant value;
   if(store.GetValue(ref key,out value)!=0) return null;
   try { return value.vt==31 ? Marshal.PtrToStringUni(value.p1) : null; }
   finally { Native.PropVariantClear(ref value); }
  } finally { if(store!=null) Marshal.ReleaseComObject(store); }
 }

 // Returns the active Stealth render endpoint: the known ID first, else by friendly name.
 public static string Find(out string name) {
  name=null;
  var enumerator=NewEnumerator();
  try {
   IMMDevice known;
   if(enumerator.GetDevice(KnownId,out known)==0) {
    try {
     uint state; known.GetState(out state);
     string n=FriendlyName(known);
     if(state==Active && n!=null && n.Contains(NameFragment)) { name=n; return KnownId; }
    } finally { Marshal.ReleaseComObject(known); }
   }
   IMMDeviceCollection devices;
   Marshal.ThrowExceptionForHR(enumerator.EnumAudioEndpoints(0,Active,out devices));
   try {
    uint count; devices.GetCount(out count);
    for(uint i=0;i<count;i++) {
     IMMDevice device; if(devices.Item(i,out device)!=0) continue;
     try {
      string n=FriendlyName(device);
      if(n!=null && n.Contains(NameFragment)) { string id; device.GetId(out id); name=n; return id; }
     } finally { Marshal.ReleaseComObject(device); }
    }
   } finally { Marshal.ReleaseComObject(devices); }
   return null;
  } finally { Marshal.ReleaseComObject(enumerator); }
 }

 static object Activate(string id,Guid iid) {
  var enumerator=NewEnumerator(); IMMDevice device=null;
  try {
   Marshal.ThrowExceptionForHR(enumerator.GetDevice(id,out device));
   object iface; Marshal.ThrowExceptionForHR(device.Activate(ref iid,23,IntPtr.Zero,out iface));
   return iface;
  } finally {
   if(device!=null) Marshal.ReleaseComObject(device);
   Marshal.ReleaseComObject(enumerator);
  }
 }

 internal static IAudioMeterInformation OpenMeter(string id) { return (IAudioMeterInformation)Activate(id,typeof(IAudioMeterInformation).GUID); }

 public static bool ExclusiveFormatSupported(string id,byte[] format) {
  var client=(IAudioClient)Activate(id,typeof(IAudioClient).GUID);
  IntPtr p=Marshal.AllocCoTaskMem(format.Length);
  try {
   Marshal.Copy(format,0,p,format.Length);
   IntPtr closest; int hr=client.IsFormatSupported(1,p,out closest);
   if(closest!=IntPtr.Zero) Marshal.FreeCoTaskMem(closest);
   return hr==0;
  } finally { Marshal.FreeCoTaskMem(p); Marshal.ReleaseComObject(client); }
 }

 static byte[] Copy(IntPtr p) {
  if(p==IntPtr.Zero) return null;
  int cb=18+(ushort)Marshal.ReadInt16(p,16);
  if((ushort)Marshal.ReadInt16(p,0)!=0xFFFE) cb=Math.Max(cb,18);
  var bytes=new byte[cb]; Marshal.Copy(p,bytes,0,cb); Marshal.FreeCoTaskMem(p);
  return bytes;
 }

 public static byte[] DeviceFormat(string id) {
  var policy=(IPolicyConfig)(object)new PolicyConfigClass();
  try { IntPtr p; Marshal.ThrowExceptionForHR(policy.GetDeviceFormat(id,false,out p)); return Copy(p); }
  finally { Marshal.ReleaseComObject(policy); }
 }

 public static byte[] MixFormat(string id) {
  var policy=(IPolicyConfig)(object)new PolicyConfigClass();
  try { IntPtr p; Marshal.ThrowExceptionForHR(policy.GetMixFormat(id,out p)); return Copy(p); }
  finally { Marshal.ReleaseComObject(policy); }
 }

 public static void SetDeviceFormat(string id,byte[] endpointFormat,byte[] mixFormat) {
  var policy=(IPolicyConfig)(object)new PolicyConfigClass();
  IntPtr e=Marshal.AllocCoTaskMem(endpointFormat.Length), m=Marshal.AllocCoTaskMem(mixFormat.Length);
  try {
   Marshal.Copy(endpointFormat,0,e,endpointFormat.Length);
   Marshal.Copy(mixFormat,0,m,mixFormat.Length);
   Marshal.ThrowExceptionForHR(policy.SetDeviceFormat(id,e,m));
  } finally { Marshal.FreeCoTaskMem(e); Marshal.FreeCoTaskMem(m); Marshal.ReleaseComObject(policy); }
 }

 public static string Describe(byte[] f) {
  if(f==null || f.Length<18) return "unknown";
  int ch=BitConverter.ToUInt16(f,2), rate=BitConverter.ToInt32(f,4), bits=BitConverter.ToUInt16(f,14);
  return string.Format(CultureInfo.InvariantCulture,"{0} Hz, {1}-bit, {2} ch",rate,bits,ch);
 }

 // Same channels/mask/subformat; different container so Windows must rebuild the stream.
 public static byte[] Alternate(byte[] f,int bits,int rate) {
  var a=(byte[])f.Clone();
  int ch=BitConverter.ToUInt16(f,2), align=ch*bits/8;
  BitConverter.GetBytes((uint)rate).CopyTo(a,4);
  BitConverter.GetBytes((uint)(rate*align)).CopyTo(a,8);
  BitConverter.GetBytes((ushort)align).CopyTo(a,12);
  BitConverter.GetBytes((ushort)bits).CopyTo(a,14);
  if(BitConverter.ToUInt16(f,0)==0xFFFE && f.Length>=40) BitConverter.GetBytes((ushort)bits).CopyTo(a,18);
  return a;
 }
}

public sealed class Options {
 public string SwarmLogDirectory;
 public string EventLogPath;
 public string PendingRestorePath;
 public bool DetectOnly;
 public double PeakThreshold=0.01;     // about -40 dBFS: clearly non-silent programme audio
 public double AudioGapSeconds=2.5;    // quieter moments shorter than this do not end "playing"
 public double OnsetGraceSeconds=6;    // healthy starts can emit one idle report just after onset
 public double SustainSeconds=12;
 public double ReportWindowSeconds=25;
 public int ReportsRequired=2;
 public double RetrySeconds=25;
 public int MaxAttempts=2;
 public double FormatHoldSeconds=2;
 public double DurationSeconds=0;      // 0 = run until stopped
 // Headset-silent state after a transmitter/headset connection rebuild: EQ nudge.
 public string PythonPath="python";
 public string NudgeScript;            // stealth_eq_nudge.py
 public string WorkingDirectory;
 public double NudgeDelaySeconds=3;    // let the rebuilt link settle
 public double RecentAudioSeconds=10;  // rebuild counts as "during playback" if audio was this recent
 public double NudgeMinIntervalSeconds=20;
 public bool ArmOnIdleReconnect=false; // also nudge at the first playback after an idle rebuild
 public double ArmMinutes=10;
 // Transmitter-not-sending state right after a rebuild during playback. Headset-silent rebuilds
 // (incidents 1, 4, 22 Sep) sent no idle reports; transmitter-silent ones (incident 5, 25 Sep 22:50)
 // sent them from +7 s, while audio played with gaps too short for the sustained rule.
 public double RebuildWatchSeconds=90;
 public double RebuildReportGraceSeconds=3; // ignore reports this soon after the rebuild
 public double AudibleReportSeconds=3;      // a report counts if Windows audio was audible this recently
}

// Follows the newest Swarm II log file without locking it.
sealed class SwarmLogTail {
 readonly string directory; string file; long position; readonly StringBuilder partial=new StringBuilder();
 public SwarmLogTail(string directory) { this.directory=directory; }

 string Newest() {
  if(!Directory.Exists(directory)) return null;
  return Directory.GetFiles(directory,"*.txt").OrderBy(p=>Path.GetFileName(p),StringComparer.Ordinal).LastOrDefault();
 }

 public string CurrentFile { get { return file; } }

 public List<string> Poll() {
  var lines=new List<string>();
  string newest=Newest();
  if(newest==null) return lines;
  if(file==null) { file=newest; position=new FileInfo(file).Length; return lines; }
  if(!string.Equals(newest,file,StringComparison.OrdinalIgnoreCase)) {
   ReadNew(lines); partial.Clear(); file=newest; position=0;
  }
  ReadNew(lines);
  return lines;
 }

 void ReadNew(List<string> lines) {
  try {
   using(var s=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
    if(s.Length<position) position=0;
    if(s.Length==position) return;
    s.Seek(position,SeekOrigin.Begin);
    var buffer=new byte[s.Length-position]; int read=0;
    while(read<buffer.Length) { int n=s.Read(buffer,read,buffer.Length-read); if(n<=0) break; read+=n; }
    position+=read;
    partial.Append(Encoding.UTF8.GetString(buffer,0,read));
   }
  } catch(IOException) { return; }
  string text=partial.ToString(); int last=text.LastIndexOf('\n');
  if(last<0) return;
  foreach(var line in text.Substring(0,last).Split('\n')) { var t=line.TrimEnd('\r'); if(t.Length>0) lines.Add(t); }
  partial.Clear(); partial.Append(text.Substring(last+1));
 }
}

public sealed class Watchdog {
 readonly Options o;
 readonly object logLock=new object();
 string endpointId, endpointName;
 IAudioMeterInformation meter;
 DateTime? audioSince; DateTime lastAudible=DateTime.MinValue;
 readonly List<DateTime> idleReports=new List<DateTime>();
 int attempts; DateTime nextAction=DateTime.MinValue; DateTime? lastRestart; bool episode; bool gaveUp;
 DateTime lastIdleLog=DateTime.MinValue;
 DateTime? nudgeAt, armedUntil; string nudgeReason; DateTime lastNudge=DateTime.MinValue;
 DateTime? rebuiltAt, watchUntil; readonly List<DateTime> rebuildIdle=new List<DateTime>();

 public Watchdog(Options options) { o=options; }

 static string Stamp(DateTime t) { return t.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz",CultureInfo.InvariantCulture); }

 static string Json(string s) {
  var b=new StringBuilder("\"");
  foreach(char c in s) {
   if(c=='"'||c=='\\') b.Append('\\').Append(c);
   else if(c<0x20) b.AppendFormat("\\u{0:x4}",(int)c);
   else b.Append(c);
  }
  return b.Append('"').ToString();
 }

 public void Log(string kind,string message,params object[] fields) {
  var now=DateTime.Now;
  var b=new StringBuilder("{\"time\":").Append(Json(Stamp(now))).Append(",\"event\":").Append(Json(kind)).Append(",\"message\":").Append(Json(message));
  for(int i=0;i+1<fields.Length;i+=2) {
   object v=fields[i+1];
   b.Append(',').Append(Json((string)fields[i])).Append(':');
   if(v==null) b.Append("null");
   else if(v is bool) b.Append((bool)v?"true":"false");
   else if(v is int||v is long||v is double||v is float) b.Append(Convert.ToString(v,CultureInfo.InvariantCulture));
   else b.Append(Json(v.ToString()));
  }
  b.Append('}');
  lock(logLock) {
   Console.WriteLine(now.ToString("HH:mm:ss",CultureInfo.InvariantCulture)+"  "+message);
   if(o.EventLogPath!=null) {
    Directory.CreateDirectory(Path.GetDirectoryName(o.EventLogPath));
    File.AppendAllText(o.EventLogPath,b.ToString()+Environment.NewLine,new UTF8Encoding(false));
   }
  }
 }

 bool EnsureEndpoint() {
  if(meter!=null) return true;
  string name; string id=Endpoint.Find(out name);
  if(id==null) return false;
  endpointId=id; endpointName=name; meter=Endpoint.OpenMeter(id);
  Log("endpoint","Watching "+name,"endpoint",id,"device_format",Endpoint.Describe(Endpoint.DeviceFormat(id)));
  return true;
 }

 void DropEndpoint() {
  if(meter!=null) { try { Marshal.ReleaseComObject(meter); } catch {} }
  meter=null; audioSince=null;
 }

 // Restores a format left behind if a previous toggle was interrupted.
 public void RestorePending() {
  if(o.PendingRestorePath==null || !File.Exists(o.PendingRestorePath)) return;
  var parts=File.ReadAllText(o.PendingRestorePath).Trim().Split('|');
  if(parts.Length!=3) { Log("restore_error","Pending-restore file is malformed; left in place for inspection","path",o.PendingRestorePath); return; }
  byte[] original=Convert.FromBase64String(parts[1]), mix=Convert.FromBase64String(parts[2]);
  Endpoint.SetDeviceFormat(parts[0],original,mix);
  bool ok=Endpoint.DeviceFormat(parts[0]).SequenceEqual(original);
  if(ok) File.Delete(o.PendingRestorePath);
  Log("format_restored",ok?"Restored the headset's original Windows format ("+Endpoint.Describe(original)+") from an interrupted restart":"Could not verify the restored format","ok",ok);
 }

 // Closes and reopens the USB playback stream by changing the device format and restoring it.
 public bool RestartStream(string reason) {
  if(endpointId==null) { string n; endpointId=Endpoint.Find(out n); endpointName=n; }
  if(endpointId==null) { Log("restart_error","Stealth playback endpoint not found; nothing changed"); return false; }
  byte[] original=Endpoint.DeviceFormat(endpointId), mix=Endpoint.MixFormat(endpointId);
  int bits=BitConverter.ToUInt16(original,14), rate=BitConverter.ToInt32(original,4);
  byte[] alternate=null;
  foreach(var candidate in new[]{ Endpoint.Alternate(original,bits==16?24:16,rate), Endpoint.Alternate(original,bits,rate==48000?96000:48000) })
   if(!candidate.SequenceEqual(original) && Endpoint.ExclusiveFormatSupported(endpointId,candidate)) { alternate=candidate; break; }
  if(alternate==null) { Log("restart_error","No alternate format is supported by the device; nothing changed","device_format",Endpoint.Describe(original)); return false; }
  if(o.PendingRestorePath!=null) {
   Directory.CreateDirectory(Path.GetDirectoryName(o.PendingRestorePath));
   File.WriteAllText(o.PendingRestorePath,endpointId+"|"+Convert.ToBase64String(original)+"|"+Convert.ToBase64String(mix));
  }
  bool ok=false;
  try {
   Log("restart_begin","Restarting the headset's USB audio stream ("+reason+"): "+Endpoint.Describe(original)+" -> "+Endpoint.Describe(alternate)+" -> back","reason",reason);
   DropEndpoint();
   Endpoint.SetDeviceFormat(endpointId,alternate,mix);
   Thread.Sleep(TimeSpan.FromSeconds(o.FormatHoldSeconds));
  } finally {
   Endpoint.SetDeviceFormat(endpointId,original,mix);
   ok=Endpoint.DeviceFormat(endpointId).SequenceEqual(original);
   if(ok && o.PendingRestorePath!=null) File.Delete(o.PendingRestorePath);
  }
  lastRestart=DateTime.Now;
  Log(ok?"restart_done":"restart_error",ok?"Stream restarted; original format "+Endpoint.Describe(original)+" restored":"Format restore could not be verified; pending-restore file kept","ok",ok);
  return ok;
 }

 // Switches the EQ preset away and back through stealth_eq_nudge.py (confirmed via Swarm's log).
 public bool Nudge(string reason) {
  if(o.NudgeScript==null) return false;
  var info=new System.Diagnostics.ProcessStartInfo(o.PythonPath,"\""+o.NudgeScript+"\" --apply --reason \""+reason+"\"") {
   UseShellExecute=false, RedirectStandardOutput=true, RedirectStandardError=true, CreateNoWindow=true,
   WorkingDirectory=o.WorkingDirectory??Path.GetDirectoryName(o.NudgeScript) };
  Log("nudge_begin","EQ nudge ("+reason+")","reason",reason);
  using(var p=System.Diagnostics.Process.Start(info)) {
   string output=p.StandardOutput.ReadToEnd(); string error=p.StandardError.ReadToEnd();
   if(!p.WaitForExit(20000)) { try { p.Kill(); } catch {} Log("nudge_error","EQ nudge timed out"); return false; }
   string last=output.Trim().Split('\n').LastOrDefault()??"";
   bool ok=p.ExitCode==0;
   Log(ok?"nudge_done":"nudge_error",ok?"EQ switched away and restored (confirmed in Swarm log)":"EQ nudge did not complete",
    "result",last.Length>400?last.Substring(0,400):last,"stderr",error.Length>300?error.Substring(0,300):error);
   return ok;
  }
 }

 static bool IsIdleReport(string line) { return line.Contains("cb_coapresource:{\"UP\":\"BT\",\"KVP\":{\"320\":"); }
 static bool IsReconnect(string line) { return line.Contains("cb_coapresource:{\"UP\":\"TX\",\"KVP\":{\"410\":"); }
 static bool IsSwarmDisconnect(string line) { return line.Contains("on_disconnected") || line.Contains("TIME_OUT cause disconnect") || line.Contains("UPDATE_DEVICE_INFO Reconnected"); }

 public void Run() {
  var tail=new SwarmLogTail(o.SwarmLogDirectory);
  var started=DateTime.Now;
  RestorePending();
  tail.Poll();
  Log("start",o.DetectOnly?"Watchdog started in detect-only mode":"Watchdog started","swarm_log",tail.CurrentFile??"(none yet)","detect_only",o.DetectOnly);
  bool missingLogged=false;
  while(o.DurationSeconds<=0 || (DateTime.Now-started).TotalSeconds<o.DurationSeconds) {
   Thread.Sleep(250);
   var now=DateTime.Now;
   try {
    if(!EnsureEndpoint()) {
     if(!missingLogged) { Log("endpoint_missing","Stealth playback endpoint not present; waiting"); missingLogged=true; }
     Thread.Sleep(2000); continue;
    }
    missingLogged=false;
    float peak; int hr=meter.GetPeakValue(out peak);
    if(hr!=0) { Log("endpoint_lost","Lost the playback endpoint meter; reacquiring","hresult",hr); DropEndpoint(); continue; }
    Step(now,peak,tail.Poll());
   } catch(Exception e) {
    Log("error",e.GetType().Name+": "+e.Message);
    DropEndpoint();
    Thread.Sleep(2000);
   }
  }
  Log("stop","Watchdog stopped");
 }

 static double Seconds(DateTime now,DateTime? since) { return since==null?0:Math.Round((now-since.Value).TotalSeconds,1); }

 // One tick: meter reading plus any new Swarm log lines. Public so recorded timelines can be replayed.
 public void Step(DateTime now,float peak,IEnumerable<string> lines) {
  bool wasPlaying=audioSince!=null;
  if(peak>=o.PeakThreshold) {
   lastAudible=now;
   if(audioSince==null) audioSince=now;
  } else if(audioSince!=null && (now-lastAudible).TotalSeconds>o.AudioGapSeconds) {
   audioSince=null;
  }
  if(watchUntil!=null && now>watchUntil.Value) { watchUntil=null; rebuildIdle.Clear(); }
  if(watchUntil!=null && wasPlaying!=(audioSince!=null))
   Log(audioSince!=null?"audio_start":"audio_stop",audioSince!=null?"Windows audio started (after rebuild)":"Windows audio stopped (after rebuild)","seconds_after_rebuild",Seconds(now,rebuiltAt));

  foreach(var line in lines) {
   if(IsIdleReport(line)) {
    idleReports.Add(now);
    double sinceAudible=(now-lastAudible).TotalSeconds;
    if(watchUntil!=null) {
     bool counts=sinceAudible<=o.AudibleReportSeconds && (now-rebuiltAt.Value).TotalSeconds>=o.RebuildReportGraceSeconds
      && (lastRestart==null || (now-lastRestart.Value).TotalSeconds>=o.OnsetGraceSeconds);
     if(counts) rebuildIdle.Add(now);
     Log("idle_after_rebuild","Headset reports an idle link after the rebuild"+(counts?" while Windows is playing audio":""),
      "seconds_after_rebuild",Seconds(now,rebuiltAt),"seconds_since_audio",Math.Round(Math.Min(sinceAudible,9999),1),"audio_run_seconds",Seconds(now,audioSince),"counts",counts);
     continue;
    }
    bool playing=audioSince!=null && (now-audioSince.Value).TotalSeconds>=o.OnsetGraceSeconds;
    if(playing && (now-lastIdleLog).TotalSeconds>=30) {
     lastIdleLog=now;
     Log("tx_idle_while_playing","Headset reports an idle link while Windows is playing audio","swarm_line",line.Length>120?line.Substring(0,120):line,"audio_run_seconds",Seconds(now,audioSince));
    }
   } else if(IsReconnect(line)) {
    bool recent=(now-lastAudible).TotalSeconds<=o.RecentAudioSeconds;
    Log("link_reconnect","Transmitter/headset connection rebuilt"+(recent?" during playback":" while idle"),"playing",recent);
    if(recent) {
     nudgeAt=now.AddSeconds(o.NudgeDelaySeconds); nudgeReason="connection rebuilt during playback";
     rebuiltAt=now; watchUntil=now.AddSeconds(o.RebuildWatchSeconds); rebuildIdle.Clear();
    }
    else if(o.ArmOnIdleReconnect) { armedUntil=now.AddMinutes(o.ArmMinutes); }
   } else if(IsSwarmDisconnect(line)) {
    string text=line.Length>22?line.Substring(22):line;
    Log("swarm_connection",text.Length>90?text.Substring(0,90):text);
   }
  }
  idleReports.RemoveAll(t=>(now-t).TotalSeconds>60);

  if(armedUntil!=null) {
   if(now>armedUntil.Value) armedUntil=null;
   else if(audioSince!=null && (now-audioSince.Value).TotalSeconds>=4 && nudgeAt==null) {
    nudgeAt=now; nudgeReason="first playback after an idle connection rebuild"; armedUntil=null;
   }
  }
  if(nudgeAt!=null && now>=nudgeAt.Value) {
   nudgeAt=null;
   if((now-lastNudge).TotalSeconds>=o.NudgeMinIntervalSeconds) {
    lastNudge=now;
    if(o.DetectOnly) Log("would_nudge","Detect-only mode: an EQ nudge would run now ("+nudgeReason+")");
    else Nudge(nudgeReason);
   }
  }

  bool sustained=audioSince!=null && (now-audioSince.Value).TotalSeconds>=o.SustainSeconds;
  int recentIdle=audioSince==null?0:idleReports.Count(t=>(now-t).TotalSeconds<=o.ReportWindowSeconds && (t-audioSince.Value).TotalSeconds>=o.OnsetGraceSeconds);
  bool afterRebuild=watchUntil!=null && rebuildIdle.Count>=o.ReportsRequired;
  bool stuck=afterRebuild || (sustained && recentIdle>=o.ReportsRequired);

  if(stuck && now>=nextAction) {
   if(!episode) {
    episode=true; attempts=0; gaveUp=false;
    Log("stuck","Silent-transmitter state detected: audio is playing but the transmitter is not sending it",
     "idle_reports",afterRebuild?rebuildIdle.Count:recentIdle,"after_rebuild",afterRebuild,"playing_seconds",Seconds(now,audioSince));
   }
   if(o.DetectOnly) {
    Log("would_restart","Detect-only mode: a stream restart would be attempted now");
    nextAction=now.AddSeconds(o.RetrySeconds*2);
   } else if(attempts<o.MaxAttempts) {
    attempts++;
    RestartStream("attempt "+attempts+" of "+o.MaxAttempts);
    idleReports.Clear(); rebuildIdle.Clear(); audioSince=null;
    nextAction=DateTime.Now.AddSeconds(o.RetrySeconds);
    if(watchUntil!=null && watchUntil.Value<nextAction.AddSeconds(20)) watchUntil=nextAction.AddSeconds(20);
   } else if(!gaveUp) {
    gaveUp=true;
    Log("gave_up","Still silent after "+o.MaxAttempts+" stream restarts. Switch Windows output to another device and back; if that fails, unplug and replug the transmitter, then pause and resume the media.");
   }
  }
  if(episode && sustained && recentIdle==0 && (now-audioSince.Value).TotalSeconds>=o.SustainSeconds+o.OnsetGraceSeconds) {
   Log("recovered","Transmitter is sending audio again (no idle-link reports during playback)","attempts",attempts);
   episode=false; attempts=0; gaveUp=false;
  }
  if(episode && audioSince==null && (now-lastAudible).TotalSeconds>120) { episode=false; attempts=0; gaveUp=false; }
 }
}
}
