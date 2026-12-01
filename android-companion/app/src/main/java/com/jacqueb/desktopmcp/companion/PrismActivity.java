package com.jacqueb.desktopmcp.companion;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowInsets;
import android.webkit.*;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/** Bundled UI only. The existing native MCP client owns TLS, authentication and transport. */
public final class PrismActivity extends Activity {
    private static final String ORIGIN="https://dmcp-ui.invalid";
    private static final Set<String> CONTEXTS=set("user","system","elevated_user");
    private static final Set<String> GRANTS=set("user_command","admin_command","elevated_user_command",
        "process_spawn_detached","git_status","fs_read","fs_list","fs_search","fs_batch","git_diff",
        "use_repository","git_snapshot","patch_prepare","patch_review","patch_status","patch_apply","git_commit_patch","system_volume_status");
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler ui=new Handler(Looper.getMainLooper());
    // Only worker accesses the authenticated client and returned host registry.
    private McpClient client;
    private ConnectionStore connectionStore,actionStore;
    private final Map<String,JSONObject> hosts=new HashMap<>();
    private WebView web;
    private volatile boolean destroyed=false;
    private boolean permissionDialog=false;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        connectionStore=new ConnectionStore(this);
        actionStore=new ConnectionStore(this,"secure_actions","dmcp.actions.v1","dmcp-actions-v1");
        getWindow().setStatusBarColor(Color.rgb(10,16,28));
        getWindow().setNavigationBarColor(Color.rgb(10,16,28));
        android.widget.FrameLayout safeRoot=new android.widget.FrameLayout(this);
        safeRoot.setBackgroundColor(Color.rgb(10,16,28));
        web=new WebView(this);
        web.setBackgroundColor(Color.rgb(10,16,28));
        safeRoot.addView(web,new android.widget.FrameLayout.LayoutParams(-1,-1));
        if(Build.VERSION.SDK_INT>=30){
            getWindow().setDecorFitsSystemWindows(false);
            if(getWindow().getInsetsController()!=null)getWindow().getInsetsController().setSystemBarsAppearance(0,
                android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS|android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }else getWindow().getDecorView().setSystemUiVisibility(
            android.view.View.SYSTEM_UI_FLAG_LAYOUT_STABLE|android.view.View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN|android.view.View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        safeRoot.setOnApplyWindowInsetsListener((v,insets)->{
            if(Build.VERSION.SDK_INT>=30){
                android.graphics.Insets bars=insets.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                android.graphics.Insets ime=insets.getInsets(WindowInsets.Type.ime());
                v.setPadding(bars.left,bars.top,bars.right,Math.max(bars.bottom,ime.bottom));
                return WindowInsets.CONSUMED;
            }
            v.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
            return insets.consumeSystemWindowInsets();
        });
        WebSettings settings=web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setDomStorageEnabled(false);
        settings.setGeolocationEnabled(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        web.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest request){return true;}
            @Override public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest request){
                Uri u=request.getUrl();String path=u.getPath();
                if(!"https".equals(u.getScheme())||!"dmcp-ui.invalid".equals(u.getHost())||u.getPort()!=-1||
                    !"GET".equals(request.getMethod())||path==null||!path.matches("/[A-Za-z0-9_./-]+")||path.contains(".."))
                    return denied();
                String asset="ui"+path;
                try{
                    String mime=path.endsWith(".html")?"text/html":path.endsWith(".js")?"text/javascript":
                        path.endsWith(".css")?"text/css":path.endsWith(".svg")?"image/svg+xml":null;
                    if(mime==null)return denied();
                    Map<String,String> headers=new HashMap<>();
                    headers.put("Cache-Control","no-store");
                    headers.put("X-Content-Type-Options","nosniff");
                    headers.put("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'");
                    return new WebResourceResponse(mime,"UTF-8",200,"OK",headers,getAssets().open(asset));
                }catch(IOException e){return new WebResourceResponse("text/plain","UTF-8",404,"Not Found",Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));}
            }
        });
        web.setWebChromeClient(new WebChromeClient());
        web.addJavascriptInterface(new Bridge(),"DesktopMcp");
        setContentView(safeRoot);safeRoot.requestApplyInsets();web.loadUrl(ORIGIN+"/index.html");
    }
    private static WebResourceResponse denied(){
        return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",Collections.emptyMap(),new ByteArrayInputStream(new byte[0]));
    }
    @Override protected void onDestroy(){
        destroyed=true;worker.shutdownNow();if(web!=null){web.removeJavascriptInterface("DesktopMcp");web.destroy();web=null;}super.onDestroy();
    }
    private static Set<String> set(String... values){return new HashSet<>(Arrays.asList(values));}
    private interface Work { JSONObject run() throws Exception; }
    private static JSONObject json(Object... entries)throws JSONException{
        JSONObject result=new JSONObject();for(int i=0;i<entries.length;i+=2)result.put((String)entries[i],entries[i+1]);return result;
    }
    private static String validId(String id)throws Exception{
        if(id==null||!id.matches("[a-f0-9]{32}"))throw new Exception("Select a valid PC");return id;
    }
    private static String uuid(String s)throws Exception{
        if(!UUID.fromString(s).toString().equals(s))throw new Exception("Invalid session identifier");return s;
    }
    private void reply(String id,JSONObject result,boolean ok){
        ui.post(()->{
            if(destroyed||web==null)return;
            web.evaluateJavascript("window.mcpReply("+JSONObject.quote(id)+","+ok+","+result.toString()+")",null);
        });
    }
    private void error(String id,String message){
        try{reply(id,json("message",message==null?"Request failed":message),false);}catch(JSONException ignored){}
    }
    private boolean validCall(String id,String data){
        return !destroyed&&id!=null&&id.matches("[0-9]{1,12}")&&data!=null&&data.length()<=32768;
    }
    private void enqueue(String id,Work work){
        if(destroyed)return;
        try{worker.execute(()->{try{reply(id,work.run(),true);}catch(Exception e){error(id,e.getMessage());}});}
        catch(RejectedExecutionException e){error(id,"Connection closed");}
    }
    private JSONObject refresh()throws Exception{
        requireClient();JSONObject result=client.call("list_projects",new JSONObject());
        JSONArray projects=result.getJSONArray("projects");hosts.clear();
        for(int i=0;i<projects.length();i++){JSONObject h=projects.getJSONObject(i);hosts.put(validId(h.getString("host_id")),h);}
        return result;
    }
    private void requireClient()throws Exception{if(client==null)throw new Exception("Connect to your gateway first");}
    private JSONObject target(JSONObject input)throws Exception{
        requireClient();String host=validId(input.getString("host_id"));
        JSONObject h=hosts.get(host);
        if(h==null||!h.optBoolean("connected"))throw new Exception("PC is not connected");
        return json("host_id",host,"workspace_id","default","request_id",UUID.randomUUID().toString());
    }
    private static String command(String value)throws Exception{
        if(value.trim().isEmpty()||value.getBytes(StandardCharsets.UTF_8).length>2000)throw new Exception("Command must contain 1–2000 UTF-8 bytes");
        return value;
    }
    private JSONObject dispatch(String name,JSONObject input)throws Exception{
        if("list_projects".equals(name))return refresh();
        JSONObject args=target(input);
        if(name.startsWith("terminal_")){
            String context=input.getString("context");
            if(!CONTEXTS.contains(context))throw new Exception("Invalid context");
            args.put("context",context);
            switch(name){
                case "terminal_open": case "terminal_list": break;
                case "terminal_run":
                    args.put("terminal_id",uuid(input.getString("terminal_id")));
                    args.put("command",command(input.getString("command")));break;
                case "terminal_read":
                    args.put("terminal_id",uuid(input.getString("terminal_id")));
                    long offset=input.optLong("offset",0);
                    if(offset<0)throw new Exception("Invalid output offset");
                    args.put("offset",offset);break;
                case "terminal_close":args.put("terminal_id",uuid(input.getString("terminal_id")));break;
                default:throw new Exception("Unsupported terminal operation");
            }
        }else if(set("user_command","admin_command","elevated_user_command").contains(name)){
            args.put("command",command(input.getString("command")));
        }else if(set("user_command_result","admin_command_result","elevated_user_command_result").contains(name)){
            args.put("run_id",uuid(input.getString("run_id")));
        }else if("quick_action".equals(name)){
            name="user_command";String action=input.getString("action");
            switch(action){
                case "volume":
                    int v=input.getInt("volume");
                    if(v<0||v>100)throw new Exception("Invalid volume");
                    args.put("command",MainActivity.volumeScript(v));break;
                case "volume_state":
                    args.put("command",AudioActions.script("volume_state",0));break;
                case "mute_state":
                    args.put("command",AudioActions.script("mute_state",0));break;
                case "mute":
                    args.put("command",AudioActions.script("mute",input.getBoolean("muted")?1:0));break;
                case "status":
                    args.put("command","Get-CimInstance Win32_OperatingSystem | Select Caption,LastBootUpTime,FreePhysicalMemory; Get-PSDrive -PSProvider FileSystem");break;
                case "message":
                    args.put("command",command("& msg.exe '*' "+MainActivity.psQuote(input.getString("message"))));break;
                default:throw new Exception("Unsupported quick action");
            }
        }else throw new Exception("Unsupported operation");
        return client.call(name,args);
    }

    private final class Bridge {
        @JavascriptInterface public void connect(String id,String raw){
            if(!validCall(id,raw))return;
            enqueue(id,()->{
                JSONObject config=new JSONObject(raw);
                McpClient candidate=new McpClient(PrismActivity.this,config.getString("endpoint"),config.getString("token"),config.getString("ca"));
                client=candidate;
                try{JSONObject result=refresh();connectionStore.save(config);return result;}catch(Exception e){client=null;hosts.clear();throw e;}
            });
        }
        @JavascriptInterface public void restore(String id){
            if(!validCall(id,""))return;
            enqueue(id,()->{
                JSONObject config=connectionStore.load();
                if(config==null)return json("saved",false);
                client=new McpClient(PrismActivity.this,config.getString("endpoint"),config.getString("token"),config.getString("ca"));
                try{return refresh().put("saved",true);}catch(Exception e){client=null;hosts.clear();throw e;}
            });
        }
        @JavascriptInterface public void forget(String id){
            if(!validCall(id,""))return;
            enqueue(id,()->{client=null;hosts.clear();connectionStore.forget();return json("forgotten",true);});
        }
        @JavascriptInterface public void disconnect(String id){
            if(!validCall(id,""))return;
            enqueue(id,()->{client=null;hosts.clear();return json("disconnected",true);});
        }
        @JavascriptInterface public void call(String id,String name,String raw){
            if(!validCall(id,raw)||name==null||name.length()>60)return;
            enqueue(id,()->dispatch(name,new JSONObject(raw)));
        }
        @JavascriptInterface public void loadActions(String id){
            if(!validCall(id,""))return;
            enqueue(id,()->{JSONObject data=actionStore.load();return data==null?json("version",1,"layouts",new JSONObject(),"custom",new JSONArray()):data;});
        }
        @JavascriptInterface public void saveActions(String id,String raw){
            if(destroyed||id==null||!id.matches("[0-9]{1,12}")||raw==null)return;
            if(raw.getBytes(StandardCharsets.UTF_8).length>262144){error(id,"Dashboard exceeds 256 KiB storage limit");return;}
            enqueue(id,()->{
                JSONObject data=new JSONObject(raw);
                if(data.optInt("version")!=1||data.optJSONObject("layouts")==null||data.optJSONArray("custom")==null)
                    throw new Exception("Invalid dashboard data");
                actionStore.save(data);return json("saved",true);
            });
        }
        @JavascriptInterface public void requestPermissions(String id,String raw){
            if(!validCall(id,raw))return;
            ui.post(()->{
                try{
                    if(destroyed||permissionDialog){error(id,"A permission review is already open");return;}
                    JSONObject input=new JSONObject(raw);
                    String host=validId(input.getString("host_id"));
                    String duration=input.getString("duration");
                    if(!set("15m","45m","1h","4h","permanent").contains(duration))throw new Exception("Invalid duration");
                    JSONArray selections=input.getJSONArray("capabilities");
                    LinkedHashSet<String> capabilities=new LinkedHashSet<>();
                    for(int i=0;i<selections.length();i++){
                        String item=selections.getString(i);
                        if(!GRANTS.contains(item)||!capabilities.add(item))throw new Exception("Invalid permission selection");
                    }
                    if(capabilities.isEmpty())throw new Exception("Select at least one permission");
                    permissionDialog=true;
                    String text="PC: "+host+"\nDuration: "+("permanent".equals(duration)?"Until revoked":duration)+"\n\n"+String.join("\n",capabilities)+"\n\nEach permission is a request. The PC owner must approve it; this does not bypass owner consent.";
                    AlertDialog dialog=new AlertDialog.Builder(PrismActivity.this)
                        .setTitle("Review permission requests").setMessage(text)
                        .setNegativeButton("Cancel",(d,w)->error(id,"Request canceled"))
                        .setPositiveButton("Send requests",(d,w)->enqueue(id,()->{
                            target(input);JSONArray results=new JSONArray();
                            JSONArray enabled=hosts.get(host).optJSONArray("tools");
                            Set<String> supported=new HashSet<>();if(enabled!=null)for(int i=0;i<enabled.length();i++)supported.add(enabled.optString(i));
                            for(String cap:capabilities)if(!supported.contains(cap))throw new Exception("Gateway policy does not enable "+cap+" on the selected PC");
                            for(String cap:capabilities){
                                try{
                                    JSONObject args=target(input).put("capability",cap).put("duration",duration);
                                    JSONObject response=client.call("request_permission",args);
                                    results.put(json("capability",cap,"response",response));
                                }catch(Exception e){results.put(json("capability",cap,"error",e.getMessage()));break;}
                            }
                            return json("results",results,"requested_count",capabilities.size());
                        })).setOnCancelListener(d->error(id,"Request canceled")).create();
                    dialog.setOnDismissListener(d->permissionDialog=false);dialog.show();
                }catch(Exception e){permissionDialog=false;error(id,e.getMessage());}
            });
        }
    }
}
