package org.pqchat.dht.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.pqchat.dht.BuildConfig
import org.pqchat.dht.crypto.BinaryFrameCodec
import org.pqchat.dht.debug.MessageDebugLogger
import org.pqchat.dht.debug.MessageDebugLogger.TrafficPacketCategory
import org.pqchat.dht.debug.MessageDebugLogger.TrafficTimelineEvent
import org.pqchat.dht.ui.theme.AmberWarning
import org.pqchat.dht.ui.theme.CryptoPurple
import org.pqchat.dht.ui.theme.ElectricGreen
import org.pqchat.dht.ui.theme.LocalAppColors
import org.pqchat.dht.ui.theme.NeonCyan
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Perspective mode for the debug-only Cover Traffic Topology Visualizer.
 *
 * @property label Display label shown on the perspective selector toggle.
 */
enum class VisualizerPerspective(val label: String) {
    SPLIT("Split View"),
    DEVELOPER("Developer"),
    ADVERSARY("Adversary")
}

/**
 * Aggregated traffic breakdown metrics computed from [MessageDebugLogger.trafficEvents].
 *
 * @property totalPackets Total number of captured traffic timeline events.
 * @property realCount Count of authentic user message packets.
 * @property coverCount Count of empty cover traffic packets.
 * @property poissonNoiseCount Count of synthetic Poisson noise packets.
 * @property coverAckCount Count of cover-traffic acknowledgment packets.
 * @property republishCount Count of blind third-party republish packets.
 * @property controlCount Count of protocol control frames (rekey/handshake).
 * @property coverRatioPercent Percentage of total packets consisting of masking traffic.
 * @property allFramesUniform900B `true` if every observed frame is exactly 900 bytes.
 */
data class TrafficBreakdown(
    val totalPackets: Int,
    val realCount: Int,
    val coverCount: Int,
    val poissonNoiseCount: Int,
    val coverAckCount: Int,
    val republishCount: Int,
    val controlCount: Int,
    val coverRatioPercent: Float,
    val allFramesUniform900B: Boolean
)

/**
 * Normalized timeline bar projection separating developer ground-truth categories
 * from the adversary's uniform 900-byte observation.
 *
 * @property normalizedX Horizontal timeline coordinate normalized to `[0f, 1f]`.
 * @property category Ground-truth [TrafficPacketCategory] for the developer lane.
 * @property frameSizeBytes Actual wire frame size in bytes.
 * @property adversaryUniformBytes Constant padded size (900 bytes) visible to an external observer.
 */
data class TimelineMarker(
    val normalizedX: Float,
    val category: TrafficPacketCategory,
    val frameSizeBytes: Int,
    val adversaryUniformBytes: Int
)

/**
 * Computes summary packet statistics across authentic vs cover/Poisson streams.
 */
fun computeTrafficBreakdown(events: List<TrafficTimelineEvent>): TrafficBreakdown {
    if (events.isEmpty()) {
        return TrafficBreakdown(
            totalPackets = 0,
            realCount = 0,
            coverCount = 0,
            poissonNoiseCount = 0,
            coverAckCount = 0,
            republishCount = 0,
            controlCount = 0,
            coverRatioPercent = 0f,
            allFramesUniform900B = true
        )
    }

    var real = 0
    var cover = 0
    var poisson = 0
    var ack = 0
    var republish = 0
    var control = 0
    var uniform900 = true

    for (ev in events) {
        if (ev.frameSizeBytes != BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES) {
            uniform900 = false
        }
        when (ev.category) {
            TrafficPacketCategory.REAL_MESSAGE -> real++
            TrafficPacketCategory.COVER_TRAFFIC -> cover++
            TrafficPacketCategory.POISSON_NOISE -> poisson++
            TrafficPacketCategory.COVER_ACK -> ack++
            TrafficPacketCategory.BLIND_REPUBLISH -> republish++
            TrafficPacketCategory.CONTROL_FRAME -> control++
        }
    }

    val total = events.size
    val masking = cover + poisson + ack + republish
    val ratio = (masking.toFloat() / total.toFloat()) * 100f
    return TrafficBreakdown(
        totalPackets = total,
        realCount = real,
        coverCount = cover,
        poissonNoiseCount = poisson,
        coverAckCount = ack,
        republishCount = republish,
        controlCount = control,
        coverRatioPercent = ratio,
        allFramesUniform900B = uniform900
    )
}

/**
 * Maps events inside `[nowMs - windowMs, nowMs]` onto `[0f, 1f]` timeline coordinates.
 */
fun computeTimelineMarkers(
    events: List<TrafficTimelineEvent>,
    windowMs: Long = 60_000L,
    nowMs: Long = System.currentTimeMillis()
): List<TimelineMarker> {
    if (events.isEmpty() || windowMs <= 0L) return emptyList()
    val startMs = nowMs - windowMs
    return events
        .filter { it.timestampMs >= startMs && it.timestampMs <= nowMs }
        .map { ev ->
            val normX = ((ev.timestampMs - startMs).toDouble() / windowMs.toDouble())
                .toFloat()
                .coerceIn(0f, 1f)
            TimelineMarker(
                normalizedX = normX,
                category = ev.category,
                frameSizeBytes = ev.frameSizeBytes,
                adversaryUniformBytes = BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES
            )
        }
}

private val AdversaryUniformColor = Color(0xFF90A4AE)
private val ControlFrameColor = Color(0xFF4FC3F7)

private fun developerColorFor(category: TrafficPacketCategory): Color = when (category) {
    TrafficPacketCategory.REAL_MESSAGE -> ElectricGreen
    TrafficPacketCategory.COVER_TRAFFIC -> NeonCyan
    TrafficPacketCategory.POISSON_NOISE -> CryptoPurple
    TrafficPacketCategory.COVER_ACK -> AmberWarning
    TrafficPacketCategory.BLIND_REPUBLISH -> Color(0xFFFFB74D)
    TrafficPacketCategory.CONTROL_FRAME -> ControlFrameColor
}

/**
 * Debug-only Jetpack Compose visualizer rendering a live animated DHT leaf-node topology graph
 * and dual-lane Developer vs. Adversary Poisson timeline sourced from [MessageDebugLogger].
 *
 * Color-coding distinguishing cover/Poisson packets from authentic messages is shown ONLY on
 * the Developer lane; the Adversary lane illustrates a constant, uniform 900-byte BEP-44 stream.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NetworkTopologyVisualizer(
    modifier: Modifier = Modifier
) {
    if (!BuildConfig.DEBUG) return

    val appColors = LocalAppColors.current
    val events by MessageDebugLogger.trafficEvents.collectAsState()
    var perspective by remember { mutableStateOf(VisualizerPerspective.SPLIT) }
    val breakdown = remember(events) { computeTrafficBreakdown(events) }

    val infiniteTransition = rememberInfiniteTransition(label = "topology_pulse")
    val animPhase by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2800, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "packet_phase"
    )

    val referenceNowMs = remember(events) {
        val latest = events.maxOfOrNull { it.timestampMs } ?: System.currentTimeMillis()
        maxOf(System.currentTimeMillis(), latest)
    }
    val timelineMarkers = remember(events, referenceNowMs) {
        computeTimelineMarkers(events = events, windowMs = 60_000L, nowMs = referenceNowMs)
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .testTag("network_topology_visualizer"),
        shape = RoundedCornerShape(14.dp),
        color = appColors.surface,
        border = BorderStroke(1.dp, NeonCyan.copy(alpha = 0.45f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Network Topology & Cover Traffic",
                        style = MaterialTheme.typography.titleMedium,
                        color = NeonCyan,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "DEBUG ONLY • BuildConfig.DEBUG",
                        style = MaterialTheme.typography.labelSmall,
                        color = appColors.textSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = ElectricGreen.copy(alpha = 0.14f)
                ) {
                    Text(
                        text = if (breakdown.allFramesUniform900B) "100% Uniform 900 B" else "Mixed Frame Sizes",
                        style = MaterialTheme.typography.labelSmall,
                        color = ElectricGreen,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Perspective Switcher & Demo Controls
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                VisualizerPerspective.values().forEach { mode ->
                    val selected = perspective == mode
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .background(
                                if (selected) NeonCyan.copy(alpha = 0.2f)
                                else appColors.surfaceVariant
                            )
                            .border(
                                width = 1.dp,
                                color = if (selected) NeonCyan else appColors.textSecondary.copy(alpha = 0.3f),
                                shape = RoundedCornerShape(8.dp)
                            )
                            .clickable { perspective = mode }
                            .padding(vertical = 6.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = mode.label,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (selected) NeonCyan else appColors.textSecondary,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { MessageDebugLogger.emitDebugDemoBurst() },
                    modifier = Modifier.weight(1f),
                    border = BorderStroke(1.dp, CryptoPurple.copy(alpha = 0.6f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = CryptoPurple)
                ) {
                    Text("Simulate Poisson Burst", style = MaterialTheme.typography.labelMedium)
                }
                OutlinedButton(
                    onClick = { MessageDebugLogger.clearTrafficEvents() },
                    border = BorderStroke(1.dp, appColors.textSecondary.copy(alpha = 0.3f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = appColors.textSecondary)
                ) {
                    Text("Clear", style = MaterialTheme.typography.labelMedium)
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Topology Graph Canvas(es)
            when (perspective) {
                VisualizerPerspective.SPLIT -> {
                    TopologyGraphCard(
                        title = "Developer View (Color-Coded Ground Truth)",
                        subtitle = "Internal traffic classification before 900B AES-256-GCM framing",
                        events = events,
                        animPhase = animPhase,
                        adversaryMode = false
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    TopologyGraphCard(
                        title = "Adversary View (External DHT / Network Observer)",
                        subtitle = "Uniform 900 B BEP-44 ciphertext frames — zero statistical distinction",
                        events = events,
                        animPhase = animPhase,
                        adversaryMode = true
                    )
                }

                VisualizerPerspective.DEVELOPER -> {
                    TopologyGraphCard(
                        title = "Developer View (Color-Coded Ground Truth)",
                        subtitle = "Distinguishes authentic payloads from Poisson & Cover Noise",
                        events = events,
                        animPhase = animPhase,
                        adversaryMode = false
                    )
                }

                VisualizerPerspective.ADVERSARY -> {
                    TopologyGraphCard(
                        title = "Adversary View (External DHT / Network Observer)",
                        subtitle = "Constant-size 900 B Poisson stream indistinguishable from cover traffic",
                        events = events,
                        animPhase = animPhase,
                        adversaryMode = true
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Timeline Oscilloscope (60s Rolling Window)
            Text(
                text = "60s Poisson Transmission Timeline",
                style = MaterialTheme.typography.labelLarge,
                color = appColors.textPrimary,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(6.dp))

            if (perspective == VisualizerPerspective.SPLIT || perspective == VisualizerPerspective.DEVELOPER) {
                TimelineLaneCard(
                    title = "Developer Timeline (Ground Truth)",
                    markers = timelineMarkers,
                    adversaryMode = false
                )
                Spacer(modifier = Modifier.height(8.dp))
            }

            if (perspective == VisualizerPerspective.SPLIT || perspective == VisualizerPerspective.ADVERSARY) {
                TimelineLaneCard(
                    title = "Adversary Timeline (Uniform 900 B Stream)",
                    markers = timelineMarkers,
                    adversaryMode = true
                )
                Spacer(modifier = Modifier.height(8.dp))
            }

            // Legend (Developer Ground Truth colors only shown when Developer view is visible)
            if (perspective != VisualizerPerspective.ADVERSARY) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    LegendDot("Real Message", ElectricGreen)
                    LegendDot("Cover Traffic", NeonCyan)
                    LegendDot("Poisson Noise", CryptoPurple)
                    LegendDot("Cover ACK / Republish", AmberWarning)
                    LegendDot("Control (Rekey/QR)", ControlFrameColor)
                }
                Spacer(modifier = Modifier.height(10.dp))
            }

            // Summary Counters
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(appColors.surfaceVariant)
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                MetricCell("Total Packets", "${breakdown.totalPackets}", appColors.textPrimary)
                MetricCell("Real", "${breakdown.realCount}", ElectricGreen)
                MetricCell("Cover / Noise", "${breakdown.coverCount + breakdown.poissonNoiseCount}", NeonCyan)
                MetricCell("Cover Ratio", "${breakdown.coverRatioPercent.toInt()}%", CryptoPurple)
            }
        }
    }
}

@Composable
private fun TopologyGraphCard(
    title: String,
    subtitle: String,
    events: List<TrafficTimelineEvent>,
    animPhase: Float,
    adversaryMode: Boolean
) {
    val appColors = LocalAppColors.current
    val surfaceColor = appColors.surfaceVariant
    val recentPackets = remember(events) { events.takeLast(8) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(surfaceColor)
            .border(
                1.dp,
                if (adversaryMode) AdversaryUniformColor.copy(alpha = 0.4f) else NeonCyan.copy(alpha = 0.3f),
                RoundedCornerShape(10.dp)
            )
            .padding(10.dp)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = if (adversaryMode) AdversaryUniformColor else NeonCyan,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = appColors.textSecondary
        )
        Spacer(modifier = Modifier.height(8.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(165.dp)
        ) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val ringRadius = minOf(size.width, size.height) * 0.37f
            val peerCount = 8
            val dhtNodes = List(peerCount) { i ->
                val angle = (2.0 * PI * i / peerCount) - (PI / 2.0)
                Offset(
                    x = center.x + (ringRadius * cos(angle)).toFloat(),
                    y = center.y + (ringRadius * sin(angle)).toFloat()
                )
            }

            // Outer Kademlia K=8 DHT Ring
            drawCircle(
                color = if (adversaryMode) AdversaryUniformColor.copy(alpha = 0.28f)
                else CryptoPurple.copy(alpha = 0.28f),
                radius = ringRadius,
                center = center,
                style = Stroke(
                    width = 2f,
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 8f), 0f)
                )
            )

            // Links between local Leaf Node and K=8 DHT peers
            dhtNodes.forEachIndexed { idx, nodePos ->
                drawLine(
                    color = if (adversaryMode) AdversaryUniformColor.copy(alpha = 0.25f)
                    else NeonCyan.copy(alpha = 0.22f),
                    start = center,
                    end = nodePos,
                    strokeWidth = 2f
                )

                val packet = recentPackets.getOrNull(idx % maxOf(1, recentPackets.size))
                val progress = ((animPhase + idx * 0.125f) % 1.0f)
                if (packet != null) {
                    val isIncoming = packet.direction == "INCOMING" && !adversaryMode
                    val startPt = if (isIncoming) nodePos else center
                    val endPt = if (isIncoming) center else nodePos
                    val orbCenter = Offset(
                        x = startPt.x + (endPt.x - startPt.x) * progress,
                        y = startPt.y + (endPt.y - startPt.y) * progress
                    )
                    val orbColor = if (adversaryMode) AdversaryUniformColor else developerColorFor(packet.category)
                    val orbRadius = if (adversaryMode) 6.5f else when (packet.category) {
                        TrafficPacketCategory.REAL_MESSAGE -> 7.5f
                        else -> 6f
                    }
                    drawCircle(
                        color = orbColor.copy(alpha = 0.28f),
                        radius = orbRadius * 1.8f,
                        center = orbCenter
                    )
                    drawCircle(
                        color = orbColor,
                        radius = orbRadius,
                        center = orbCenter
                    )
                }

                // DHT peer node dot
                drawCircle(
                    color = if (adversaryMode) AdversaryUniformColor else Color(0xFF7E57C2),
                    radius = 9f,
                    center = nodePos
                )
            }

            // Central PQChat Leaf Node (Tor SOCKS5 / Poisson Queue)
            drawCircle(
                color = (if (adversaryMode) AdversaryUniformColor else ElectricGreen).copy(alpha = 0.22f),
                radius = 22f,
                center = center
            )
            drawCircle(
                color = if (adversaryMode) AdversaryUniformColor else ElectricGreen,
                radius = 13f,
                center = center
            )
        }
    }
}

@Composable
private fun TimelineLaneCard(
    title: String,
    markers: List<TimelineMarker>,
    adversaryMode: Boolean
) {
    val appColors = LocalAppColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(appColors.surfaceVariant)
            .padding(horizontal = 10.dp, vertical = 8.dp)
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelSmall,
            color = if (adversaryMode) AdversaryUniformColor else appColors.textPrimary,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(modifier = Modifier.height(6.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
        ) {
            val baselineY = size.height - 6f
            drawLine(
                color = appColors.textSecondary.copy(alpha = 0.3f),
                start = Offset(0f, baselineY),
                end = Offset(size.width, baselineY),
                strokeWidth = 1.5f
            )
            markers.forEach { marker ->
                val x = (marker.normalizedX * (size.width - 10f)).coerceIn(2f, size.width - 8f)
                val barColor = if (adversaryMode) AdversaryUniformColor else developerColorFor(marker.category)
                // Adversary observes identical 900B pulse height for every packet.
                val barHeight = if (adversaryMode) {
                    size.height * 0.72f
                } else {
                    when (marker.category) {
                        TrafficPacketCategory.REAL_MESSAGE -> size.height * 0.85f

                        TrafficPacketCategory.CONTROL_FRAME -> size.height * 0.72f

                        TrafficPacketCategory.COVER_TRAFFIC -> size.height * 0.56f

                        TrafficPacketCategory.POISSON_NOISE -> size.height * 0.48f

                        TrafficPacketCategory.COVER_ACK,
                        TrafficPacketCategory.BLIND_REPUBLISH -> size.height * 0.62f
                    }
                }
                drawRoundRect(
                    color = barColor,
                    topLeft = Offset(x, baselineY - barHeight),
                    size = Size(width = 6f, height = barHeight),
                    cornerRadius = CornerRadius(3f, 3f)
                )
            }
        }
    }
}

@Composable
private fun LegendDot(label: String, color: Color) {
    val appColors = LocalAppColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = appColors.textSecondary
        )
    }
}

@Composable
private fun MetricCell(label: String, value: String, valueColor: Color) {
    val appColors = LocalAppColors.current
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value,
            style = MaterialTheme.typography.labelLarge,
            color = valueColor,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = appColors.textSecondary
        )
    }
}
