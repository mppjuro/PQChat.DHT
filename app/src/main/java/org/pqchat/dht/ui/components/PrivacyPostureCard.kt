package org.pqchat.dht.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import java.util.Locale
import org.pqchat.dht.data.settings.PrivacyPosture
import org.pqchat.dht.data.settings.PrivacyProfile
import org.pqchat.dht.ui.theme.LocalAppColors

/**
 * Compact three-way selector allowing the user to switch between [PrivacyProfile] presets.
 *
 * @param selectedProfile Currently selected preset.
 * @param isCustomOverride When `true`, displays a subtle note indicating manual overrides.
 * @param onSelectProfile Callback invoked when the user selects a preset.
 */
@Composable
fun PrivacyProfileSelectorRow(
    selectedProfile: PrivacyProfile,
    isCustomOverride: Boolean,
    onSelectProfile: (PrivacyProfile) -> Unit
) {
    val appColors = LocalAppColors.current
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            PrivacyProfile.entries.forEach { profile ->
                val isSelected = selectedProfile == profile && !isCustomOverride
                val tag = when (profile) {
                    PrivacyProfile.FAST -> "privacy_profile_fast"
                    PrivacyProfile.BALANCED -> "privacy_profile_balanced"
                    PrivacyProfile.HIGH_PRIVACY -> "privacy_profile_high_privacy"
                }
                val label = if (profile == PrivacyProfile.HIGH_PRIVACY) "High Privacy" else profile.displayName
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .testTag(tag)
                        .clip(RoundedCornerShape(10.dp))
                        .background(
                            if (isSelected) appColors.primary.copy(alpha = 0.16f) else appColors.surfaceVariant
                        )
                        .border(
                            width = 1.dp,
                            color = if (isSelected) appColors.primary else appColors.border,
                            shape = RoundedCornerShape(10.dp)
                        )
                        .clickable { onSelectProfile(profile) }
                        .padding(vertical = 8.dp, horizontal = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                        color = if (isSelected) appColors.primary else appColors.textPrimary,
                        maxLines = 1
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = if (isCustomOverride) {
                "Base: ${selectedProfile.displayName} (custom toggle override active)"
            } else {
                selectedProfile.summary
            },
            style = MaterialTheme.typography.labelSmall,
            color = appColors.textSecondary
        )
    }
}

/**
 * Compact status card summarizing active security protections, traffic shaping state, and
 * honest limitations for the current [PrivacyPosture].
 *
 * @param posture Computed snapshot of active protections and limitations.
 * @param modifier Optional [Modifier] applied to the outer card container.
 */
@Composable
fun PrivacyPostureCard(
    posture: PrivacyPosture,
    modifier: Modifier = Modifier
) {
    val appColors = LocalAppColors.current
    val profileLabel = if (posture.isCustomOverride) {
        "${posture.profile.displayName} (Custom)"
    } else {
        posture.profile.displayName
    }
    val lambdaLabel = String.format(Locale.US, "1/%.0f s^-1", 1.0 / posture.poissonLambdaPerSec)
    val etaLabel = posture.nextScheduledSendEtaSeconds?.let { "${it}s" } ?: "idle"
    val pollingLabel = if (posture.constantRatePollingEnabled) {
        "Constant-Rate (${posture.activePollingIntervalSeconds}s)"
    } else {
        "Adaptive (${posture.activePollingIntervalSeconds}s)"
    }
    val poissonLabel = if (posture.strictPoissonEnabled) {
        "ON ($lambdaLabel, next ~$etaLabel, q=${posture.outboundQueueDepth})"
    } else {
        "OFF (immediate send, q=${posture.outboundQueueDepth})"
    }

    Surface(
        color = appColors.surfaceVariant.copy(alpha = 0.65f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, appColors.border),
        modifier = modifier
            .fillMaxWidth()
            .testTag("privacy_posture_card")
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = "Privacy Posture — $profileLabel",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = appColors.textPrimary
            )
            Spacer(modifier = Modifier.height(6.dp))
            PostureRow("Tor / Fail-Closed", posture.torStateLabel)
            PostureRow("Strict Poisson", poissonLabel)
            PostureRow("Polling Mode", pollingLabel)
            PostureRow("Reed-Solomon", posture.attachmentCoding.label)
            PostureRow("Direct Stream", posture.directStreamStatus)
            PostureRow("SQIsign Direct Text", if (posture.sqiSignDirectTextEnabled) "ON (experimental)" else "OFF")
            PostureRow(
                "Silent Downgrade",
                if (posture.downgradeBlockedOnFailure) "Blocked on network/Tor failure" else "Allowed"
            )
            if (posture.limitations.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                posture.limitations.forEach { note ->
                    Text(
                        text = "• $note",
                        style = MaterialTheme.typography.labelSmall,
                        color = appColors.textSecondary
                    )
                }
            }
        }
    }
}

@Composable
private fun PostureRow(label: String, value: String) {
    val appColors = LocalAppColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 1.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = appColors.textSecondary
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelSmall,
            fontFamily = FontFamily.Monospace,
            color = appColors.textPrimary
        )
    }
}
