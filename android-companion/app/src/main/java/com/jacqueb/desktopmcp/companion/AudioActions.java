package com.jacqueb.desktopmcp.companion;

/** Windows Core Audio endpoint operations; no changes for state queries. */
final class AudioActions {
    static String script(String operation,int value) {
        final String invocation;
        switch(operation){
            case "volume_state":invocation="[DmcpAudio]::Volume()";break;
            case "mute_state":invocation="[DmcpAudio]::Muted()";break;
            case "mute":invocation="[DmcpAudio]::Mute("+ (value==1?"$true":"$false") +")";break;
            default:throw new IllegalArgumentException("Unsupported audio operation");
        }
        return "$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition @'\n"+
            "using System; using System.Runtime.InteropServices;\n"+
            "[ComImport,Guid(\"BCDE0395-E52F-467C-8E3D-C4579291692E\")] class EnumDev {}\n"+
            "[ComImport,Guid(\"A95664D2-9614-4F35-A746-DE8DB63617E6\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IEnum { void Skip(); void GetDefaultAudioEndpoint(int f,int r,out IDevice d); }\n"+
            "[ComImport,Guid(\"D666063F-1587-4E43-81F1-B948E807363F\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IDevice { void Activate(ref Guid id,int c,IntPtr p,[MarshalAs(UnmanagedType.IUnknown)] out object o); }\n"+
            "[ComImport,Guid(\"5CDF2C82-841E-4546-9722-0CF74078229A\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IAudio { void A(); void B(); void C(); void D(); void E(); void F(); void GetMasterVolumeLevelScalar(out float v); void H(); void I(); void J(); void K(); void SetMute([MarshalAs(UnmanagedType.Bool)] bool v,ref Guid ctx); void GetMute([MarshalAs(UnmanagedType.Bool)] out bool v); }\n"+
            "public class DmcpAudio { static IAudio Open(){ IDevice d; ((IEnum)new EnumDev()).GetDefaultAudioEndpoint(0,1,out d); Guid id=typeof(IAudio).GUID; object o; d.Activate(ref id,23,IntPtr.Zero,out o); return (IAudio)o; } public static int Volume(){float v;Open().GetMasterVolumeLevelScalar(out v);return (int)Math.Round(v*100);} public static bool Muted(){bool v;Open().GetMute(out v);return v;} public static bool Mute(bool value){IAudio a=Open();Guid id=Guid.Empty;a.SetMute(value,ref id);bool v;a.GetMute(out v);return v;}}\n'@\n"+invocation;
    }
}
