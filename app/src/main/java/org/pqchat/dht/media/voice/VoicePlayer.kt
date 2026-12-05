package org.pqchat.dht.media.voice

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import kotlinx.coroutines.*
import kotlin.math.max

/**
 * Audio playback player for ultra-low-bitrate micro-voice notes.
 * Decodes compressed vocoder bytes into 8 kHz mono 16-bit PCM and streams to AudioTrack.
 */
class VoicePlayer(
    private val scope: CoroutineScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
) {
    /**
     * Global test-mode controls for [VoicePlayer].
     */
    companion object {
        /**
         * Enables silent timer-driven PCM playback progress for headless CI emulators
         * running with `-noaudio` where hardware AudioTrack output is unavailable.
         */
        @Volatile
        var isSyntheticAudioTestMode: Boolean = false
    }

    private var playJob: Job? = null

    /** Returns `true` if voice playback is currently active. */
    fun isPlaying(): Boolean = playJob?.isActive == true

    /**
     * Plays compressed voice bytes.
     * @param voiceBytes Compressed vocoder bytes (LPC-10 / Codec2-inspired stream).
     * @param onProgress Callback with normalized playback progress (0.0 to 1.0).
     * @param onCompletion Callback invoked when playback finishes.
     */
    fun play(
        voiceBytes: ByteArray,
        onProgress: ((Float) -> Unit)? = null,
        onCompletion: (() -> Unit)? = null
    ) {
        stop()
        playJob = scope.launch {
            val pcmSamples = VoiceCodec.decode(voiceBytes)
            try {
                if (pcmSamples.isEmpty()) return@launch
                if (isSyntheticAudioTestMode) {
                    for (step in 1..3) {
                        delay(500L)
                        withContext(Dispatchers.Main) { onProgress?.invoke(step / 3f) }
                    }
                } else {
                    playPcm(pcmSamples, onProgress)
                }
            } finally {
                pcmSamples.fill(0)
                withContext(Dispatchers.Main) { onCompletion?.invoke() }
            }
        }
    }

    private suspend fun playPcm(samples: ShortArray, onProgress: ((Float) -> Unit)?) {
        val minBufferSize = AudioTrack.getMinBufferSize(
            VoiceCodec.SAMPLE_RATE, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT
        )
        val track = try {
            AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setSampleRate(VoiceCodec.SAMPLE_RATE)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .build()
                )
                .setBufferSizeInBytes(max(minBufferSize, VoiceCodec.FRAME_SIZE * Short.SIZE_BYTES))
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
        } catch (_: IllegalArgumentException) {
            return
        } catch (_: UnsupportedOperationException) {
            return
        }

        try {
            if (track.state != AudioTrack.STATE_INITIALIZED) return
            track.play()
            var offset = 0
            while (offset < samples.size) {
                currentCoroutineContext().ensureActive()
                val count = minOf(samples.size - offset, VoiceCodec.FRAME_SIZE)
                val written = track.write(samples, offset, count, AudioTrack.WRITE_NON_BLOCKING)
                if (written < 0) return
                offset += written
                if (written == 0) delay(10)
                reportPlaybackProgress(track, samples.size, onProgress)
            }

            // The final write can complete while the track is still playing buffered speech.
            withTimeoutOrNull(2_000L) {
                while (track.playbackHeadPosition < samples.size) {
                    delay(20)
                    reportPlaybackProgress(track, samples.size, onProgress)
                }
            }
        } catch (_: IllegalStateException) {
            // The audio output became unavailable.
        } finally {
            track.release()
        }
    }

    private suspend fun reportPlaybackProgress(track: AudioTrack, count: Int, onProgress: ((Float) -> Unit)?) {
        val progress = (track.playbackHeadPosition.toFloat() / count).coerceIn(0f, 1f)
        withContext(Dispatchers.Main) { onProgress?.invoke(progress) }
    }

    /** Stops current playback immediately. */
    fun stop() {
        playJob?.cancel()
        playJob = null
    }
}
