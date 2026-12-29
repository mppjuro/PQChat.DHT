package org.pqchat.dht.research

import net.lingala.zip4j.io.outputstream.ZipOutputStream
import net.lingala.zip4j.model.ZipParameters
import net.lingala.zip4j.model.enums.AesKeyStrength
import net.lingala.zip4j.model.enums.EncryptionMethod
import java.io.File
import java.io.IOException
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** App-private samples collected under local consent. Only the encrypted snapshot is shared. */
class LocalEncryptedResearchStore(private val directory: File) {
    private val _writeFailed = MutableStateFlow(false)
    /** Observable flag that becomes true if writing a local research CSV row fails with an I/O error. */
    val writeFailed = _writeFailed.asStateFlow()

    private enum class Table(val filename: String, val header: String) {
        PACKETS("research_packet_events.csv", "event_id,role,payload_bytes,rtt_ms,nodes_queried,nodes_responded,success,network_type"),
        RETENTION("research_ttl_samples.csv", "sample_id,elapsed_hours,is_alive,k_alive,replication_k,republish_mode,probe_rtt_ms,nodes_queried,nodes_responded,replica_survival_ratio"),
        INTERVALS("research_traffic_intervals.csv", "event_id,role,scheduled_delay_ms,actual_delay_ms,wake_up_jitter_ms,poisson_lambda")
    }

    /** Appends a [PacketTelemetryEvent] row to the local packet events CSV table. */
    fun record(event: PacketTelemetryEvent) {
        val network = when (event.networkType) {
            "WIFI", "LTE_CELLULAR", "VPN", "ETHERNET", "TOR_SOCKS5" -> event.networkType
            else -> "UNKNOWN"
        }
        append(Table.PACKETS, event.eventId, event.role, event.payloadBytes, event.rttMs,
            event.nodesQueried, event.nodesResponded, event.success, network)
    }

    /** Appends a [TtlSampleEvent] row to the local DHT retention samples CSV table. */
    fun record(sample: TtlSampleEvent) {
        append(Table.RETENTION, sample.sampleId, sample.elapsedHours, sample.isAlive, sample.kAlive,
            sample.replicationK, sample.republishMode, sample.probeRttMs, sample.nodesQueried,
            sample.nodesResponded, sample.replicaSurvivalRatio)
    }

    /** Appends a [TrafficIntervalEvent] row to the local traffic intervals CSV table. */
    fun record(event: TrafficIntervalEvent) {
        append(Table.INTERVALS, event.eventId, event.role, event.scheduledDelayMs,
            event.actualDelayMs, event.wakeUpJitterMs, event.poissonLambda)
    }

    @Synchronized
    private fun append(table: Table, id: String, vararg values: Any) {
        directory.mkdirs()
        val file = File(directory, table.filename)
        // Only generated per-observation UUIDs are eligible for cross-export deduplication.
        val eventId = runCatching { UUID.fromString(id) }.getOrElse { UUID.randomUUID() }
        val needsHeader = file.length() == 0L
        try {
            file.appendText(buildString {
                if (needsHeader) appendLine(table.header)
                append(eventId)
                for (value in values) append(',').append(value)
                appendLine()
            })
        } catch (_: IOException) {
            _writeFailed.value = true
        }
    }

    /**
     * Deletes local raw trace CSV and archive files older than [retentionMs] to enforce bounded local storage.
     * Returns the number of expired files removed.
     */
    @Synchronized
    fun purgeExpiredRawTraces(retentionMs: Long, nowMs: Long = System.currentTimeMillis()): Int {
        if (!directory.exists() || retentionMs <= 0L) return 0
        val cutoffMs = nowMs - retentionMs
        var deleted = 0
        directory.listFiles { f ->
            f.isFile && (f.extension.equals("csv", ignoreCase = true) || f.extension.equals("zip", ignoreCase = true))
        }?.forEach { file ->
            if (file.lastModified() in 1L..cutoffMs && file.delete()) {
                deleted++
            }
        }
        return deleted
    }

    /** Deletes all stored local passive research files and resets the write-error indicator. */
    @Synchronized
    fun clearAll(): Int {
        if (!directory.exists()) {
            _writeFailed.value = false
            return 0
        }
        var deleted = 0
        directory.listFiles { f -> f.isFile }?.forEach { file ->
            if (file.delete()) deleted++
        }
        _writeFailed.value = false
        return deleted
    }

    /** Writes a consistent AES-256 ZIP snapshot without staging a plaintext archive. */
    @Synchronized
    fun export(cache: File, password: CharArray): File {
        require(password.size >= 12)
        val samples = Table.entries.map { File(directory, it.filename) }.filter { it.length() > 0 }
        check(samples.isNotEmpty()) { "No local samples have been recorded yet." }
        val exports = File(cache, "research_exports").apply { mkdirs() }
        val archive = File.createTempFile("open-science-", ".zip", exports)
        try {
            ZipOutputStream(archive.outputStream().buffered(), password).use { zip ->
                for (sample in samples) {
                    zip.putNextEntry(ZipParameters().apply {
                        fileNameInZip = sample.name
                        isEncryptFiles = true
                        encryptionMethod = EncryptionMethod.AES
                        aesKeyStrength = AesKeyStrength.KEY_STRENGTH_256
                    })
                    sample.inputStream().use { it.copyTo(zip) }
                    zip.closeEntry()
                }
            }
            return archive
        } catch (error: Throwable) {
            archive.delete()
            throw error
        }
    }
}
