package com.jacqueb.desktopmcp.companion;

import android.app.*;
import android.os.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.text.InputType;
import android.view.View;
import android.widget.*;
import org.json.*;
import java.util.*;
import java.util.concurrent.*;

public final class MainActivity extends Activity {
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler ui=new Handler(Looper.getMainLooper());
    private McpClient client;
    private LinearLayout body;
    private TextView status, console;
    private Spinner devices, contexts, terminals;
    private EditText command;
    private final ArrayList<JSONObject> hosts=new ArrayList<>();
    private final ArrayList<String> terminalIds=new ArrayList<>();
    private boolean busy=false, polling=false, destroyed=false;
    private long selectionEpoch=0;
    private long offset=0;
    private String activeTerminal="", activeHost="", activeContext="";
    private final int ink=Color.rgb(227,234,244), panel=Color.rgb(24,32,43), background=Color.rgb(13,18,25);
    interface Job { JSONObject run() throws Exception; }
    interface Done { void accept(JSONObject result) throws Exception; }
    static JSONObject obj(Object... pairs) throws JSONException {
        JSONObject j=new JSONObject();for(int i=0;i<pairs.length;i+=2)j.put((String)pairs[i],pairs[i+1]);return j;
    }
    static Object find(Object j,String key) {
        if(j instanceof JSONObject){JSONObject o=(JSONObject)j;if(o.has(key))return o.opt(key);
            for(Iterator<String> it=o.keys();it.hasNext();){Object v=find(o.opt(it.next()),key);if(v!=null)return v;}}
        return null;
    }
    @Override public void onCreate(Bundle b){super.onCreate(b);getWindow().setStatusBarColor(background);setup();}
    @Override protected void onDestroy(){destroyed=true;polling=false;ui.removeCallbacksAndMessages(null);worker.shutdownNow();super.onDestroy();}
    private int dp(int v){return Math.round(v*getResources().getDisplayMetrics().density);}
    private void page(String title){
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);scroll.setBackgroundColor(background);
        body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);body.setPadding(dp(20),dp(24),dp(20),dp(32));
        scroll.addView(body);setContentView(scroll);label(title,28);
    }
    private TextView label(String t,int size){TextView v=new TextView(this);v.setText(t);v.setTextSize(size);v.setTextColor(ink);v.setPadding(0,dp(8),0,dp(8));body.addView(v);return v;}
    private EditText field(String hint,boolean multiline){EditText e=new EditText(this);e.setHint(hint);e.setTextColor(ink);e.setHintTextColor(0xffa0aab8);e.setSingleLine(!multiline);if(multiline)e.setMinLines(3);body.addView(e);return e;}
    private Button button(String title,Runnable r){Button b=new Button(this);b.setText(title);b.setAllCaps(false);b.setOnClickListener(v->r.run());body.addView(b);return b;}
    private Spinner spinner(String... values){Spinner s=new Spinner(this);body.addView(s);options(s,Arrays.asList(values));return s;}
    private void options(Spinner s,List<String> v){ArrayAdapter<String>a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,v);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);s.setAdapter(a);}
    private void setup(){
        clearTerminal();client=null;devices=null;contexts=null;terminals=null;console=null;page("Desktop MCP");
        label("Connect through your existing private WireGuard network. Credentials are not saved by this preview.",15);
        EditText endpoint=field("https://gateway-host:port/mcp",false);
        EditText token=field("Phone controller token",false);token.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        EditText ca=field("Gateway CA (PEM)",true);
        status=label("",14);
        button("Connect",()->{
            if(busy)return;
            String u=endpoint.getText().toString(),t=token.getText().toString().trim(),p=ca.getText().toString();
            submit(()->{McpClient candidate=new McpClient(this,u,t,p);JSONObject result=candidate.call("list_projects",new JSONObject());client=candidate;return result;},r->{token.setText("");dashboard();showHosts(r);});
        });
    }
    private void submit(Job job,Done done){
        if(busy||destroyed)return;busy=true;setSelectorsEnabled(false);status.setText("Contacting gateway…");
        worker.execute(()->{try{JSONObject result=job.run();ui.post(()->{
            if(destroyed)return;busy=false;setSelectorsEnabled(true);try{status.setText("Gateway responded");done.accept(result);}catch(Exception ex){status.setText("Error: "+ex.getMessage());}
        });}catch(Exception ex){ui.post(()->{if(!destroyed){busy=false;setSelectorsEnabled(true);polling=false;status.setText("Error: "+ex.getMessage());}});}});
    }
    private void setSelectorsEnabled(boolean enabled){if(devices!=null)devices.setEnabled(enabled);if(contexts!=null)contexts.setEnabled(enabled);if(terminals!=null)terminals.setEnabled(enabled);}
    private String host() throws Exception {int i=devices.getSelectedItemPosition();if(i<0||i>=hosts.size())throw new Exception("Select a PC first");JSONObject h=hosts.get(i);if(!h.optBoolean("connected"))throw new Exception("Selected PC is offline");return h.getString("host_id");}
    private String context(){return String.valueOf(contexts.getSelectedItem());}
    private JSONObject args(String h,Object... fields)throws JSONException{JSONObject j=obj("host_id",h,"workspace_id","default","request_id",UUID.randomUUID().toString());for(int i=0;i<fields.length;i+=2)j.put((String)fields[i],fields[i+1]);return j;}
    private void tool(String name,Done done,Object... fields){try{JSONObject a=args(host(),fields);submit(()->client.call(name,a),done);}catch(Exception ex){status.setText(ex.getMessage());}}
    private void showHosts(JSONObject result)throws Exception{
        JSONArray a=result.getJSONArray("projects");hosts.clear();ArrayList<String> names=new ArrayList<>();
        for(int i=0;i<a.length();i++){JSONObject h=a.getJSONObject(i);hosts.add(h);names.add(h.optString("nickname",h.optString("host_id"))+(h.optBoolean("connected")?"  • Online":"  • Offline"));}
        options(devices,names);clearTerminal();status.setText(names.size()+" paired PCs");
    }
    private void clearTerminal(){selectionEpoch++;polling=false;activeTerminal="";activeHost="";activeContext="";offset=0;terminalIds.clear();if(terminals!=null)options(terminals,Collections.emptyList());if(console!=null)console.setText("");}
    private void dashboard(){
        page("Desktop MCP");status=label("Connected",14);
        devices=spinner();button("Refresh devices",()->submit(()->client.call("list_projects",new JSONObject()),this::showHosts));
        label("Quick actions · Windows",19);
        SeekBar volume=new SeekBar(this);volume.setMax(100);volume.setProgress(5);body.addView(volume);
        TextView pct=label("Volume: 5 / 100",14);
        volume.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener(){public void onProgressChanged(SeekBar s,int n,boolean user){pct.setText("Volume: "+n+" / 100");}public void onStartTrackingTouch(SeekBar s){}public void onStopTrackingTouch(SeekBar s){}});
        button("Set volume",()->oneShot("user_command",volumeScript(volume.getProgress())));
        button("System status",()->oneShot("user_command","Get-CimInstance Win32_OperatingSystem | Select Caption,LastBootUpTime,FreePhysicalMemory; Get-PSDrive -PSProvider FileSystem"));
        button("Send on-screen message",()->{EditText m=new EditText(this);new AlertDialog.Builder(this).setTitle("Message on selected PC").setView(m).setPositiveButton("Send",(d,w)->{String text=m.getText().toString();if(!text.trim().isEmpty())oneShot("user_command","& msg.exe '*' "+psQuote(text));}).setNegativeButton("Cancel",null).show();});
        label("Owner permissions",19);
        Spinner cap=spinner("user_command","admin_command","elevated_user_command","process_spawn_detached","fs_read","fs_list","fs_search","git_status");
        Spinner duration=spinner("15m","45m","1h","4h","permanent");
        button("Request selected permission",()->{String c=String.valueOf(cap.getSelectedItem()),d=String.valueOf(duration.getSelectedItem());
            new AlertDialog.Builder(this).setTitle("Request owner approval").setMessage(c+" · "+d).setPositiveButton("Request",(x,y)->tool("request_permission",this::display,"capability",c,"duration",d)).setNegativeButton("Cancel",null).show();});
        label("Persistent terminal",19);contexts=spinner("user","system","elevated_user");terminals=spinner();
        button("List terminals",()->tool("terminal_list",this::showTerminals,"context",context()));
        button("Open terminal",()->tool("terminal_open",r->{String id=String.valueOf(find(r,"terminal_id"));if(!id.matches("[a-f0-9-]{36}")){display(r);return;}terminalIds.clear();terminalIds.add(id);options(terminals,terminalIds);attach();},"context",context()));
        button("Attach selected terminal",this::attach);
        command=field("PowerShell / shell command",true);
        button("Run in terminal",()->{
            if(!bound())return;
            String c=command.getText().toString();if(c.trim().isEmpty()||c.length()>2000){status.setText("Enter a command of up to 2000 characters");return;}
            tool("terminal_run",r->{command.setText("");startPoll();},"context",activeContext,"terminal_id",activeTerminal,"command",c);
        });
        button("Run one-shot command",()->{String c=command.getText().toString(),ctx=context();if(!c.trim().isEmpty())oneShot(ctx.equals("system")?"admin_command":ctx.equals("user")?"user_command":"elevated_user_command",c);});
        button("Close terminal",()->{if(!bound())return;new AlertDialog.Builder(this).setTitle("Close remote terminal?").setMessage("This terminates its process tree.").setPositiveButton("Close",(d,w)->tool("terminal_close",r->{polling=false;display(r);activeTerminal="";},"context",activeContext,"terminal_id",activeTerminal)).setNegativeButton("Cancel",null).show();});
        console=label("",13);console.setTypeface(Typeface.MONOSPACE);console.setTextIsSelectable(true);console.setBackgroundColor(panel);console.setPadding(dp(10),dp(12),dp(10),dp(12));console.setMinHeight(dp(160));
        button("Disconnect app",()->{if(!busy)setup();});
        devices.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int i,long id){clearTerminal();}public void onNothingSelected(AdapterView<?> p){clearTerminal();}});
        contexts.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int i,long id){clearTerminal();}public void onNothingSelected(AdapterView<?> p){clearTerminal();}});
    }
    private static String psQuote(String s){return "'"+s.replace("'","''")+"'";}
    private static String volumeScript(int v){
        return "Add-Type -TypeDefinition @'\nusing System; using System.Runtime.InteropServices;\n"+
        "[ComImport,Guid(\"BCDE0395-E52F-467C-8E3D-C4579291692E\")] class MMDeviceEnumerator {}\n"+
        "[ComImport,Guid(\"A95664D2-9614-4F35-A746-DE8DB63617E6\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IEnum { void Skip(); void GetDefaultAudioEndpoint(int f,int r,out IDevice d); }\n"+
        "[ComImport,Guid(\"D666063F-1587-4E43-81F1-B948E807363F\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IDevice { void Activate(ref Guid id,int c,IntPtr p,[MarshalAs(UnmanagedType.IUnknown)] out object o); }\n"+
        "[ComImport,Guid(\"5CDF2C82-841E-4546-9722-0CF74078229A\"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface IVol { void A(); void B(); void C(); void D(float v,Guid g); void SetMasterVolumeLevelScalar(float v,Guid g); void E(); void GetMasterVolumeLevelScalar(out float v); }\n"+
        "public class AudioLevel { public static float Set(float value) { IDevice d; ((IEnum)new MMDeviceEnumerator()).GetDefaultAudioEndpoint(0,1,out d); Guid id=typeof(IVol).GUID; object o; d.Activate(ref id,23,IntPtr.Zero,out o); IVol vol=(IVol)o; vol.SetMasterVolumeLevelScalar(value,Guid.Empty); float actual; vol.GetMasterVolumeLevelScalar(out actual); return actual*100; } }\n'@\n[AudioLevel]::Set("+String.format(Locale.ROOT,"%.2f",v/100.0)+")";
    }
    private void display(JSONObject r){console.setText(r.toString());}
    private void oneShot(String name,String c){
        if(c.length()>2000){status.setText("Command exceeds gateway limit");return;}
        try{String h=host();JSONObject a=args(h,"command",c);submit(()->client.call(name,a),r->{display(r);Object id=find(r,"run_id");if(id!=null&&String.valueOf(id).matches("[a-f0-9-]{36}"))pollOne(h,name,String.valueOf(id),0);});}catch(Exception ex){status.setText(ex.getMessage());}
    }
    private void pollOne(String h,String name,String id,int attempt){
        if(attempt>=60||destroyed)return;ui.postDelayed(()->{
            try{if(!h.equals(host()))return;if(busy){pollOne(h,name,id,attempt+1);return;}JSONObject a=args(h,"run_id",id);submit(()->client.call(name+"_result",a),r->{display(r);Object p=find(r,"pending");if(Boolean.TRUE.equals(p))pollOne(h,name,id,attempt+1);});}catch(Exception ex){status.setText(ex.getMessage());}
        },1000);
    }
    private void showTerminals(JSONObject r){Object a=find(r,"terminals");if(!(a instanceof JSONArray)){display(r);return;}terminalIds.clear();ArrayList<String> titles=new ArrayList<>();JSONArray arr=(JSONArray)a;for(int i=0;i<arr.length();i++){JSONObject t=arr.optJSONObject(i);if(t!=null){String id=t.optString("terminal_id");terminalIds.add(id);titles.add(t.optString("state")+" · "+id);}}options(terminals,titles);display(r);}
    private void attach(){if(busy)return;try{int i=terminals.getSelectedItemPosition();if(i<0||i>=terminalIds.size())throw new Exception("Select a terminal");selectionEpoch++;polling=false;activeHost=host();activeContext=context();activeTerminal=terminalIds.get(i);offset=0;console.setText("");startPoll();}catch(Exception ex){status.setText(ex.getMessage());}}
    private boolean bound(){try{if(activeTerminal.isEmpty()||!host().equals(activeHost)||!context().equals(activeContext))throw new Exception("Attach a terminal for this PC and context");return true;}catch(Exception ex){status.setText(ex.getMessage());return false;}}
    private void startPoll(){if(polling)return;polling=true;ui.postDelayed(this::poll,500);}
    private void poll(){
        if(!polling||destroyed)return;if(!bound()){polling=false;return;}
        if(busy){ui.postDelayed(this::poll,500);return;}
        final String t=activeTerminal,h=activeHost,ctx=activeContext;final long epoch=selectionEpoch;
        try{JSONObject a=args(h,"context",ctx,"terminal_id",t,"offset",offset);submit(()->client.call("terminal_read",a),r->{
            if(epoch!=selectionEpoch||!t.equals(activeTerminal)||!h.equals(activeHost)||!ctx.equals(activeContext))return;
            Object next=find(r,"next_offset"),out=find(r,"output");
            if(!(next instanceof Number)){polling=false;display(r);return;}offset=((Number)next).longValue();
            String previous=console.getText().toString();String combined=previous+(Boolean.TRUE.equals(find(r,"truncated"))?"\n[Earlier output expired]\n":"")+(out==null?"":out.toString());console.setText(combined.substring(Math.max(0,combined.length()-100000)));
            Object term=find(r,"terminal");if(term instanceof JSONObject&&"closed".equals(((JSONObject)term).optString("state"))){polling=false;return;}ui.postDelayed(this::poll,750);
        });}catch(Exception ex){polling=false;status.setText(ex.getMessage());}
    }
}
