param([ValidateSet('Status','Disable','Restore')][string]$Action = 'Status')
$ErrorActionPreference = 'Stop'
$endpointId = '{0.0.0.00000000}.{9343231b-9d6b-4da1-865f-304fe63e9713}'
$device = Get-PnpDevice -InstanceId "SWD\MMDEVAPI\$endpointId"
if ($device.FriendlyName -ne 'Speakers (Stealth 700PC Gen 3)') { throw 'Headset endpoint identity changed; stopping.' }
if (-not ('StealthAudioEffects' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential)] public struct AudioPropertyKey {
    public Guid format; public uint id;
}
[StructLayout(LayoutKind.Explicit, Size=24)] public struct AudioPropertyValue {
    [FieldOffset(0)] public ushort type;
    [FieldOffset(8)] public uint value;
}
[ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] public class AudioEnumeratorClass {}
[ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IAudioEnumerator {
    [PreserveSig] int EnumAudioEndpoints(int flow, uint mask, out IntPtr devices);
    [PreserveSig] int GetDefaultAudioEndpoint(int flow, int role, out IAudioDevice device);
    [PreserveSig] int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id, out IAudioDevice device);
    [PreserveSig] int RegisterEndpointNotificationCallback(IntPtr callback);
    [PreserveSig] int UnregisterEndpointNotificationCallback(IntPtr callback);
}
[ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IAudioDevice {
    [PreserveSig] int Activate(ref Guid id, uint context, IntPtr parameters, out IntPtr instance);
    [PreserveSig] int OpenPropertyStore(uint access, out IAudioPropertyStore store);
    [PreserveSig] int GetId(out IntPtr id);
    [PreserveSig] int GetState(out uint state);
}
[ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IAudioPropertyStore {
    [PreserveSig] int GetCount(out uint count);
    [PreserveSig] int GetAt(uint index, out AudioPropertyKey key);
    [PreserveSig] int GetValue(ref AudioPropertyKey key, out AudioPropertyValue value);
    [PreserveSig] int SetValue(ref AudioPropertyKey key, ref AudioPropertyValue value);
    [PreserveSig] int Commit();
}
public static class StealthAudioEffects {
    public static AudioPropertyValue Access(string id, bool write, ushort type, uint value) {
        IAudioEnumerator enumerator = null;
        IAudioDevice device = null;
        IAudioPropertyStore store = null;
        try {
            enumerator = (IAudioEnumerator)(object)new AudioEnumeratorClass();
            Marshal.ThrowExceptionForHR(enumerator.GetDevice(id, out device));
            Marshal.ThrowExceptionForHR(device.OpenPropertyStore(write ? 2u : 0u, out store));
            var key = new AudioPropertyKey { format = new Guid("1da5d803-d492-4edd-8c23-e0c0ffee7f0e"), id = 5 };
            if (write) {
                if (type != 0 && type != 19) throw new InvalidOperationException("Unexpected property type");
                var next = new AudioPropertyValue { type = type, value = value };
                Marshal.ThrowExceptionForHR(store.SetValue(ref key, ref next));
                Marshal.ThrowExceptionForHR(store.Commit());
            }
            AudioPropertyValue current;
            Marshal.ThrowExceptionForHR(store.GetValue(ref key, out current));
            if (current.type != 0 && current.type != 19) throw new InvalidOperationException("Unexpected property type");
            return current;
        } finally {
            if (store != null) Marshal.ReleaseComObject(store);
            if (device != null) Marshal.ReleaseComObject(device);
            if (enumerator != null) Marshal.ReleaseComObject(enumerator);
        }
    }
}
'@
}
$before = [StealthAudioEffects]::Access($endpointId, $false, 0, 0)
$backupPath = Join-Path $PSScriptRoot 'audio-enhancements-backup.json'
if ($Action -eq 'Disable') {
    if (-not (Test-Path -LiteralPath $backupPath)) {
        [ordered]@{ EndpointId = $endpointId; Type = $before.type; Value = $before.value; SavedAt = (Get-Date).ToString('o') } |
            ConvertTo-Json | Set-Content -LiteralPath $backupPath
    }
    $after = [StealthAudioEffects]::Access($endpointId, $true, 19, 1)
    if ($after.type -ne 19 -or $after.value -ne 1) { throw 'Setting did not read back as disabled.' }
} elseif ($Action -eq 'Restore') {
    $backup = Get-Content -LiteralPath $backupPath -Raw | ConvertFrom-Json
    if ($backup.EndpointId -ne $endpointId) { throw 'Backup belongs to a different endpoint.' }
    $after = [StealthAudioEffects]::Access($endpointId, $true, $backup.Type, $backup.Value)
    if ($after.type -ne $backup.Type -or $after.value -ne $backup.Value) { throw 'Restore verification failed.' }
} else { $after = $before }
[pscustomobject]@{ Action = $Action; Endpoint = $device.FriendlyName; PropertyType = $after.type; DisableSystemEffects = $after.value }
