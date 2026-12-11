package com.ogpoopdogg.scan

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * DNS monitor. A local-only VPN that captures DNS queries (nothing else: the
 * only route is the fake DNS server address), checks each name against the
 * C2/spyware domains in the feeds, answers known-bad names with NXDOMAIN, and
 * forwards everything else to Quad9 (9.9.9.9), which also filters malware.
 * Nothing is sent anywhere except the DNS query itself.
 *
 * Limits: apps that use their own encrypted DNS (e.g. a browser's Secure DNS)
 * bypass it, and Android allows only one VPN at a time.
 */
class DnsMonitorService : VpnService() {

    companion object {
        @Volatile var running = false
        private const val ADDR = "10.111.222.1"
        private const val DNS = "10.111.222.2"
        private const val UPSTREAM = "9.9.9.9"
        const val ACTION_STOP = "com.ogpoopdogg.scan.STOP_DNS"

        fun hitsFile(ctx: Context) = File(ctx.filesDir, "dns_hits.jsonl")

        fun hitsAsFindings(ctx: Context): List<Finding> {
            val f = hitsFile(ctx)
            if (!f.exists()) return emptyList()
            val seen = LinkedHashMap<String, JSONObject>()
            f.readLines().takeLast(500).forEach { l ->
                try { val o = JSONObject(l); seen[o.getString("name")] = o } catch (_: Exception) {}
            }
            return seen.values.map {
                Finding(Severity.HIGH, "network.dns_hit", "Phone looked up a known spyware/malware server: ${it.getString("name")}",
                    "${it.optString("ioc")} (${it.optString("source")}); last seen ${it.optString("time")}; blocked.")
            }
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private val pool = Executors.newFixedThreadPool(4)
    private val notified = ConcurrentHashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopVpn(); stopSelf(); return START_NOT_STICKY }
        if (tun == null) startVpn()
        return START_STICKY
    }

    override fun onRevoke() { stopVpn(); super.onRevoke() }
    override fun onDestroy() { stopVpn(); super.onDestroy() }

    private fun startVpn() {
        val pfd = Builder().setSession("Scan DNS monitor")
            .addAddress(ADDR, 32).addDnsServer(DNS).addRoute(DNS, 32)
            .setBlocking(true).establish() ?: return
        tun = pfd
        running = true
        Thread({ loop(pfd) }, "dns-monitor").start()
    }

    private fun stopVpn() {
        running = false
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    private fun loop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n <= 0) continue
            val pkt = buf.copyOf(n)
            pool.execute { try { handle(pkt, output) } catch (_: Exception) {} }
        }
    }

    private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

    private fun handle(p: ByteArray, out: FileOutputStream) {
        if ((p[0].toInt() ushr 4) != 4 || p[9].toInt() != 17) return      // IPv4 UDP only
        val ihl = (p[0].toInt() and 0x0f) * 4
        val total = minOf(u16(p, 2), p.size)
        if (u16(p, ihl + 2) != 53) return
        val srcPort = u16(p, ihl)
        val query = p.copyOfRange(ihl + 8, total)
        val name = qname(query) ?: return

        val hit = Feeds.load(this)?.domainMatch(name)
        val answer: ByteArray = if (hit != null) {
            record(name, hit)
            nxdomain(query)
        } else {
            DatagramSocket().use { s ->
                protect(s)
                s.soTimeout = 5000
                s.send(DatagramPacket(query, query.size, InetAddress.getByName(UPSTREAM), 53))
                val rb = ByteArray(4096)
                val rp = DatagramPacket(rb, rb.size)
                s.receive(rp)
                rb.copyOf(rp.length)
            }
        }
        val resp = ipUdp(src = p.copyOfRange(16, 20), dst = p.copyOfRange(12, 16), dstPort = srcPort, payload = answer)
        synchronized(out) { out.write(resp) }
    }

    private fun qname(q: ByteArray): String? {
        if (q.size < 13) return null
        val sb = StringBuilder()
        var i = 12
        while (i < q.size) {
            val len = q[i].toInt() and 0xff
            if (len == 0) return sb.toString().lowercase()
            if (len and 0xc0 != 0 || i + 1 + len > q.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(q, i + 1, len, Charsets.US_ASCII))
            i += len + 1
        }
        return null
    }

    private fun nxdomain(q: ByteArray): ByteArray {
        // Echo the question back with QR=1, RD copied, RA=1, RCODE=3 (name does not exist).
        val qEnd = run {
            var i = 12
            while (i < q.size && q[i].toInt() != 0) i += (q[i].toInt() and 0xff) + 1
            minOf(i + 5, q.size)
        }
        val r = q.copyOf(qEnd)
        r[2] = (0x80 or (q[2].toInt() and 0x01)).toByte()
        r[3] = 0x83.toByte()
        r[6] = 0; r[7] = 0; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0
        return r
    }

    private fun ipUdp(src: ByteArray, dst: ByteArray, dstPort: Int, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val b = ByteArray(total)
        b[0] = 0x45; b[2] = (total ushr 8).toByte(); b[3] = total.toByte()
        b[6] = 0x40; b[8] = 64; b[9] = 17
        System.arraycopy(src, 0, b, 12, 4); System.arraycopy(dst, 0, b, 16, 4)
        var sum = 0
        for (i in 0 until 20 step 2) sum += u16(b, i)
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        val cs = sum.inv() and 0xffff
        b[10] = (cs ushr 8).toByte(); b[11] = cs.toByte()
        b[20] = 0; b[21] = 53
        b[22] = (dstPort ushr 8).toByte(); b[23] = dstPort.toByte()
        val ulen = 8 + payload.size
        b[24] = (ulen ushr 8).toByte(); b[25] = ulen.toByte()
        // UDP checksum 0 = "not computed", allowed for IPv4.
        System.arraycopy(payload, 0, b, 28, payload.size)
        return b
    }

    private fun record(name: String, ioc: Ioc) {
        val o = JSONObject().put("name", name).put("ioc", ioc.name).put("source", ioc.source)
            .put("time", java.time.LocalDateTime.now().withNano(0).toString())
        synchronized(this) { hitsFile(this).appendText(o.toString() + "\n") }
        val now = System.currentTimeMillis()
        if ((notified[name] ?: 0L) < now - 3_600_000) {
            notified[name] = now
            Notifier.notify(this, name.hashCode(), "Blocked a known spyware/malware server",
                "$name (${ioc.name}, ${ioc.source})")
        }
    }
}
