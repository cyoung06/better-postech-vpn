package dev.franknoh.better_postech_vpn

import android.content.Intent
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import java.net.InetAddress

/** Holds the VPN interface; the tunnel itself runs in Rust on its descriptor. */
class PvpnVpnService : VpnService() {
  override fun onCreate() {
    super.onCreate()
    instance = this
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_NOT_STICKY

  override fun onDestroy() {
    instance = null
    super.onDestroy()
  }

  /** Creates the interface and returns its descriptor, owned by the caller. */
  fun establish(args: EstablishArgs): Int {
    val b = Builder()
      .setSession("POSTECH")
      .setMtu(args.mtu)
      .addAddress(args.address, 32)
      // The tunnel's own connection to the server must not enter the tunnel.
      .addDisallowedApplication(packageName)
    for (d in args.dns) b.addDnsServer(d)
    for (s in args.searchDomains) b.addSearchDomain(s)
    for (r in args.routes) {
      val (addr, len) = r.split("/")
      b.addRoute(addr, len.toInt())
    }
    if (Build.VERSION.SDK_INT >= 33) {
      for (r in args.excludes) {
        val (addr, len) = r.split("/")
        b.excludeRoute(IpPrefix(InetAddress.getByName(addr), len.toInt()))
      }
    }
    val pfd = b.establish() ?: throw IllegalStateException("VPN permission was revoked")
    return pfd.detachFd()
  }

  companion object {
    @Volatile var instance: PvpnVpnService? = null
  }
}
