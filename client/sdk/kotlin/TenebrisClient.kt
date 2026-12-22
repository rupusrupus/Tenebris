package com.tenebris.auth

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class TenebrisProfile(
    val clientId: String,
    val serverHost: String,
    val deviceSecret: String,
    val knockSecret: String,
    val spaPort: Int = 61201,
    val slotSeconds: Int = 30,
) {
    companion object {
        fun fromFile(path: String): TenebrisProfile {
            val obj = JSONObject(File(path).readText(StandardCharsets.UTF_8))
            return TenebrisProfile(
                clientId = obj.getString("client_id"),
                serverHost = obj.getString("server_host"),
                deviceSecret = obj.getString("device_secret"),
                knockSecret = obj.getString("knock_secret"),
                spaPort = obj.optInt("spa_port", 61201),
                slotSeconds = obj.optInt("slot_seconds", 30),
            )
        }
    }
}

data class TenebrisOpenResult(
    val host: String,
    val service: String,
    val slot: Long,
    val knockPorts: List<Int>,
    val spaPort: Int,
    val dynamicPort: Int,
    val dryRun: Boolean,
)

class TenebrisClient(private val profile: TenebrisProfile) {

    suspend fun open(service: String = "ssh", dryRun: Boolean = false): TenebrisOpenResult = withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis() / 1000L
        val slot = now / profile.slotSeconds
        val devSec = hexToBytes(profile.deviceSecret)
        val knockSec = hexToBytes(profile.knockSecret)

        val knockKey = deriveKnockKey(knockSec)
        val dynKey = deriveDynKey(devSec)
        val knockPorts = computeKnockSequence(knockKey, slot)
        val dynPort = computeDynamicPort(dynKey, slot, service)
        val spaPacket = buildSpaPacket(profile.clientId, devSec, service, now)

        if (!dryRun) {
            val addr = InetAddress.getByName(profile.serverHost)
            DatagramSocket().use { sock ->
                val knockByte = byteArrayOf(1)
                for (p in knockPorts) {
                    sock.send(DatagramPacket(knockByte, 1, addr, p))
                    delay(30L)
                }
                delay(50L)
                sock.send(DatagramPacket(spaPacket, spaPacket.size, addr, profile.spaPort))
            }
        }
        TenebrisOpenResult(profile.serverHost, service, slot, knockPorts, profile.spaPort, dynPort, dryRun)
    }

    companion object {
        fun fromProfile(path: String): TenebrisClient = TenebrisClient(TenebrisProfile.fromFile(path))

        fun hkdfSha256(ikm: ByteArray, info: ByteArray): ByteArray {
            val prkMac = Mac.getInstance("HmacSHA256").apply {
                init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
            }
            val prk = prkMac.doFinal(ikm)
            val expMac = Mac.getInstance("HmacSHA256").apply {
                init(SecretKeySpec(prk, "HmacSHA256"))
                update(info)
                update(1.toByte())
            }
            return expMac.doFinal().copyOf(32)
        }

        fun deriveKnockKey(knockSecret: ByteArray): ByteArray =
            hkdfSha256(knockSecret, "knock-sequence-v1".toByteArray(StandardCharsets.UTF_8))

        fun deriveSpaKey(deviceSecret: ByteArray): ByteArray =
            hkdfSha256(deviceSecret, "spa-crypto-v1".toByteArray(StandardCharsets.UTF_8))

        fun deriveDynKey(deviceSecret: ByteArray): ByteArray =
            hkdfSha256(deviceSecret, "dynamic-port-v1".toByteArray(StandardCharsets.UTF_8))

        fun computeKnockSequence(knockKey: ByteArray, slot: Long, steps: Int = 4): List<Int> {
            val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(knockKey, "HmacSHA256")) }
            return (0 until steps).map { step ->
                val msg = ByteBuffer.allocate(12).putLong(slot).putInt(step).array()
                val digest = mac.doFinal(msg)
                val v = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFFFFFFL
                20000 + (v % 40000L).toInt()
            }
        }

        fun computeDynamicPort(dynKey: ByteArray, slot: Long, service: String = "admin"): Int {
            val svc = service.toByteArray(StandardCharsets.UTF_8)
            val msg = ByteBuffer.allocate(8 + svc.size).putLong(slot).put(svc).array()
            val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(dynKey, "HmacSHA256")) }
            val digest = mac.doFinal(msg)
            val v = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFFFFFFL
            return 10000 + (v % 50000L).toInt()
        }

        fun buildSpaPacket(clientId: String, deviceSecret: ByteArray, service: String, ts: Long): ByteArray {
            val cidBytes = clientId.toByteArray(StandardCharsets.UTF_8)
            require(cidBytes.size in 1..255) { "client_id UTF-8 length must be 1..255" }
            val spaKey = deriveSpaKey(deviceSecret)
            val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val payload = JSONObject().put("ts", ts).put("service", service).put("action", "open").toString()
                .toByteArray(StandardCharsets.UTF_8)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(spaKey, "AES"), GCMParameterSpec(128, nonce))
                updateAAD(cidBytes)
            }
            val ct = cipher.doFinal(payload)
            return ByteBuffer.allocate(1 + cidBytes.size + 12 + ct.size)
                .put(cidBytes.size.toByte())
                .put(cidBytes)
                .put(nonce)
                .put(ct)
                .array()
        }

        private fun hexToBytes(hex: String): ByteArray {
            val s = hex.trim()
            return ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }
    }
}
