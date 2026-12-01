package com.jacqueb.desktopmcp.companion;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** App-private encrypted connection profile. Never exports the decrypted token to the UI. */
final class ConnectionStore {
    private final String ALIAS;
    private final byte[] AAD;
    private final SharedPreferences prefs;
    ConnectionStore(Context context){this(context,"secure_connection","dmcp.connection.v1","dmcp-connection-profile-v1");}
    ConnectionStore(Context context,String name,String alias,String purpose){
        prefs=context.getSharedPreferences(name,Context.MODE_PRIVATE);
        ALIAS=alias;AAD=purpose.getBytes(StandardCharsets.UTF_8);
    }
    private SecretKey key(boolean create)throws Exception{
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        if(ks.containsAlias(ALIAS))return (SecretKey)ks.getKey(ALIAS,null);
        if(!create)throw new IllegalStateException("Saved connection key is unavailable");
        KeyGenerator kg=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return kg.generateKey();
    }
    void save(JSONObject profile)throws Exception{
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(AAD);
        byte[] encrypted=cipher.doFinal(profile.toString().getBytes(StandardCharsets.UTF_8));
        if(!prefs.edit().putString("iv",Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP))
            .putString("ciphertext",Base64.encodeToString(encrypted,Base64.NO_WRAP)).commit())
            throw new IllegalStateException("Could not save connection");
    }
    JSONObject load()throws Exception{
        String iv=prefs.getString("iv",null),value=prefs.getString("ciphertext",null);
        if(iv==null&&value==null)return null;
        if(iv==null||value==null)throw new IllegalStateException("Saved connection is incomplete");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.decode(iv,Base64.NO_WRAP)));
        cipher.updateAAD(AAD);
        return new JSONObject(new String(cipher.doFinal(Base64.decode(value,Base64.NO_WRAP)),StandardCharsets.UTF_8));
    }
    void forget()throws Exception{
        if(!prefs.edit().clear().commit())throw new IllegalStateException("Could not clear saved connection");
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);if(ks.containsAlias(ALIAS))ks.deleteEntry(ALIAS);
    }
}
