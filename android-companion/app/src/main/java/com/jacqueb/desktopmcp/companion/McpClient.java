package com.jacqueb.desktopmcp.companion;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import org.json.JSONObject;
import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.UUID;
import javax.net.ssl.*;

final class McpClient {
    private static final String VERSION = "2026-07-28";
    private final Context context;
    private final URL endpoint;
    private final String token;
    private final SSLSocketFactory tls;
    McpClient(Context context, String endpoint, String token, String caPem) throws Exception {
        this.context = context.getApplicationContext();
        this.endpoint = new URL(endpoint.trim());
        if (!"https".equals(this.endpoint.getProtocol()) || !"/mcp".equals(this.endpoint.getPath())
                || this.endpoint.getUserInfo()!=null || this.endpoint.getQuery()!=null || this.endpoint.getRef()!=null
                || this.endpoint.getHost().isEmpty()) throw new IOException("Enter a private HTTPS gateway URL ending in /mcp");
        if (!token.matches("[a-fA-F0-9]{64}")) throw new IOException("A 256-bit controller token is required");
        this.token=token;
        KeyStore anchors=KeyStore.getInstance(KeyStore.getDefaultType()); anchors.load(null);
        CertificateFactory factory=CertificateFactory.getInstance("X.509");
        int i=0;
        for (java.security.cert.Certificate cert : factory.generateCertificates(
                new ByteArrayInputStream(caPem.getBytes(StandardCharsets.US_ASCII)))) {
            anchors.setCertificateEntry("gateway-"+i++,cert);
        }
        if(i==0) throw new IOException("The gateway CA certificate is required");
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(anchors);
        SSLContext ssl=SSLContext.getInstance("TLS"); ssl.init(null,tm.getTrustManagers(),null);
        tls=ssl.getSocketFactory();
    }
    JSONObject call(String name,JSONObject args) throws Exception {
        String id=UUID.randomUUID().toString();
        JSONObject meta=new JSONObject().put("io.modelcontextprotocol/protocolVersion",VERSION)
            .put("io.modelcontextprotocol/clientCapabilities",new JSONObject());
        JSONObject params=new JSONObject().put("name",name).put("arguments",args).put("_meta",meta);
        JSONObject req=new JSONObject().put("jsonrpc","2.0").put("id",id).put("method","tools/call").put("params",params);
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        Network net=cm.getActiveNetwork();
        NetworkCapabilities caps=net==null?null:cm.getNetworkCapabilities(net);
        if(caps==null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IOException("Connect the authorized Desktop MCP WireGuard tunnel first");
        HttpsURLConnection c=(HttpsURLConnection)net.openConnection(endpoint);
        try {
            c.setSSLSocketFactory(tls); // default hostname verification remains enabled
            c.setInstanceFollowRedirects(false); c.setConnectTimeout(10000); c.setReadTimeout(65000);
            c.setRequestMethod("POST"); c.setDoOutput(true);
            c.setRequestProperty("Authorization","Bearer "+token);
            c.setRequestProperty("Content-Type","application/json");
            c.setRequestProperty("Accept","application/json, text/event-stream");
            c.setRequestProperty("MCP-Protocol-Version",VERSION);
            c.setRequestProperty("MCP-Method","tools/call");
            c.setRequestProperty("MCP-Name",name);
            byte[] bytes=req.toString().getBytes(StandardCharsets.UTF_8);
            if(bytes.length>65536) throw new IOException("Request too large");
            c.setFixedLengthStreamingMode(bytes.length);
            try(OutputStream out=c.getOutputStream()){out.write(bytes);}
            int status=c.getResponseCode();
            if(status!=200) throw new IOException("Gateway returned HTTP "+status);
            ByteArrayOutputStream out=new ByteArrayOutputStream();
            try(InputStream in=c.getInputStream()){
                byte[] buf=new byte[4096]; int n;
                while((n=in.read(buf))!=-1){if(out.size()+n>1048576)throw new IOException("Response too large");out.write(buf,0,n);}
            }
            JSONObject response=new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));
            if(!id.equals(response.optString("id")))throw new IOException("Mismatched gateway response");
            if(response.has("error"))throw new IOException(response.getJSONObject("error").optString("message"));
            JSONObject result=response.getJSONObject("result");
            if(result.optBoolean("isError"))throw new IOException(result.optJSONArray("content")==null?"MCP request denied":result.optJSONArray("content").optJSONObject(0).optString("text","MCP request denied"));
            return result.getJSONObject("structuredContent");
        } finally { c.disconnect(); }
    }
}
