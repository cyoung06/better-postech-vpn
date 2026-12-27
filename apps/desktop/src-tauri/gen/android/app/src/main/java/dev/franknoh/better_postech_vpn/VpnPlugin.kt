package dev.franknoh.better_postech_vpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class EstablishArgs {
  lateinit var address: String
  var mtu: Int = 1400
  var dns: Array<String> = arrayOf()
  var routes: Array<String> = arrayOf()
  var excludes: Array<String> = arrayOf()
  var searchDomains: Array<String> = arrayOf()
}

@InvokeArg
class CredentialArgs {
  lateinit var username: String
  var password: String? = null
}

@TauriPlugin
class VpnPlugin(private val activity: Activity) : Plugin(activity) {
  /** Asks for VPN permission if needed. */
  @Command
  fun prepare(invoke: Invoke) {
    val intent = VpnService.prepare(activity)
    if (intent == null) {
      startService()
      invoke.resolve(JSObject().put("granted", true))
    } else {
      startActivityForResult(invoke, intent, "prepared")
    }
  }

  @ActivityCallback
  fun prepared(invoke: Invoke, result: ActivityResult) {
    val granted = result.resultCode == Activity.RESULT_OK
    if (granted) startService()
    invoke.resolve(JSObject().put("granted", granted))
  }

  @Command
  fun establish(invoke: Invoke) {
    val args = invoke.parseArgs(EstablishArgs::class.java)
    try {
      val service = PvpnVpnService.instance ?: throw IllegalStateException("the VPN service is not running")
      val fd = service.establish(args)
      invoke.resolve(JSObject().put("fd", fd))
    } catch (e: Exception) {
      invoke.reject(e.message ?: "could not create the VPN interface")
    }
  }

  @Command
  fun stop(invoke: Invoke) {
    PvpnVpnService.instance?.stopSelf()
    invoke.resolve()
  }

  /** Saves the password encrypted with a Keystore key. */
  @Command
  fun storePassword(invoke: Invoke) {
    val args = invoke.parseArgs(CredentialArgs::class.java)
    try {
      val cipher = Cipher.getInstance(CIPHER)
      cipher.init(Cipher.ENCRYPT_MODE, key())
      val data = cipher.iv + cipher.doFinal((args.password ?: "").toByteArray())
      prefs().edit().putString(args.username, Base64.encodeToString(data, Base64.NO_WRAP)).apply()
      invoke.resolve()
    } catch (e: Exception) {
      invoke.reject(e.message ?: "could not save the password")
    }
  }

  @Command
  fun loadPassword(invoke: Invoke) {
    val args = invoke.parseArgs(CredentialArgs::class.java)
    val stored = prefs().getString(args.username, null)
    if (stored == null) {
      invoke.resolve(JSObject().put("password", null))
      return
    }
    try {
      val data = Base64.decode(stored, Base64.NO_WRAP)
      val cipher = Cipher.getInstance(CIPHER)
      cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, data, 0, IV_LEN))
      val password = String(cipher.doFinal(data, IV_LEN, data.size - IV_LEN))
      invoke.resolve(JSObject().put("password", password))
    } catch (e: Exception) {
      invoke.reject(e.message ?: "could not read the password")
    }
  }

  @Command
  fun deletePassword(invoke: Invoke) {
    val args = invoke.parseArgs(CredentialArgs::class.java)
    prefs().edit().remove(args.username).apply()
    invoke.resolve()
  }

  private fun prefs() = activity.getSharedPreferences("credentials", Context.MODE_PRIVATE)

  private fun key(): SecretKey {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    gen.init(
      KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .build()
    )
    return gen.generateKey()
  }

  private fun startService() {
    activity.startService(Intent(activity, PvpnVpnService::class.java))
  }

  companion object {
    private const val KEY_ALIAS = "pvpn-password"
    private const val CIPHER = "AES/GCM/NoPadding"
    private const val IV_LEN = 12
  }
}
