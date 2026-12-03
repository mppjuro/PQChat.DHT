package org.pqchat.dht.ui.util

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import org.pqchat.dht.ui.MainActivity

/**
 * Manages Android notification channels and OPSEC-hardened notifications that redact
 * sender identities and plaintext previews from system notification surfaces.
 */
object NotificationHelper {

    /** Notification channel ID for incoming encrypted message alerts. */
    const val CHANNEL_ID = "pqchat_messages"
    private const val CHANNEL_NAME = "Encrypted P2P Messages"
    private const val CHANNEL_DESC = "Notifications for post-quantum rendezvous messages on BitTorrent DHT"

    /** Notification channel ID for persistent foreground listener and worker notifications. */
    const val FOREGROUND_CHANNEL_ID = "pqchat_foreground_service"
    private const val FOREGROUND_CHANNEL_NAME = "PQChat Background Listener"
    private const val FOREGROUND_CHANNEL_DESC = "Keeps post-quantum DHT listener active in low-latency mode"

    /** Notification ID used by [org.pqchat.dht.service.ChatHeadService]. */
    const val FOREGROUND_NOTIFICATION_ID = 4402

    /** Notification ID used when [org.pqchat.dht.traffic.PollingWorker] promotes to foreground. */
    const val POLLING_WORKER_NOTIFICATION_ID = 4403

    /** Redacted notification body displayed for incoming encrypted text messages. */
    const val DEFAULT_ENCRYPTED_PREVIEW = "New post-quantum encrypted message received"

    /** Redacted notification body displayed for incoming encrypted images. */
    const val ENCRYPTED_IMAGE_PREVIEW = "📷 Encrypted image received"

    /**
     * Redacts plaintext message previews before passing them to Android's NotificationManager
     * so OS notification services and logcat never receive decrypted message content.
     */
    fun sanitizeNotificationPreview(messagePreview: String): String {
        return if (messagePreview.contains("Encrypted image", ignoreCase = true) || messagePreview.contains("📷")) {
            ENCRYPTED_IMAGE_PREVIEW
        } else {
            DEFAULT_ENCRYPTED_PREVIEW
        }
    }

    /**
     * Registers the high-priority message channel and low-priority foreground service channel
     * on Android O (API 26) and above.
     *
     * @param context Android context used to access [NotificationManager].
     */
    fun createNotificationChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            val importance = NotificationManager.IMPORTANCE_HIGH
            val channel = NotificationChannel(CHANNEL_ID, CHANNEL_NAME, importance).apply {
                description = CHANNEL_DESC
                enableVibration(true)
                lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
            }
            manager.createNotificationChannel(channel)

            val fgChannel = NotificationChannel(
                FOREGROUND_CHANNEL_ID,
                FOREGROUND_CHANNEL_NAME,
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = FOREGROUND_CHANNEL_DESC
                setShowBadge(false)
            }
            manager.createNotificationChannel(fgChannel)
        }
    }

    /**
     * Builds the persistent foreground service notification used by `ChatHeadService`.
     *
     * @param context Android context used to create the notification and launch intent.
     * @return Configured ongoing [android.app.Notification].
     */
    fun createForegroundNotification(context: Context): android.app.Notification {
        createNotificationChannel(context)

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(context, FOREGROUND_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PQChat: Persistent background listener")
            .setContentText("BitTorrent DHT connection active (low-latency mode)")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    /**
     * Creates a low-priority foreground notification for [org.pqchat.dht.traffic.PollingWorker]
     * (`dataSync` type) so Android 15 Doze maintenance and Poisson cover traffic run reliably.
     */
    fun createPollingWorkerForegroundNotification(
        context: Context,
        isBatteryOptimized: Boolean
    ): android.app.Notification {
        createNotificationChannel(context)

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val detailText = if (isBatteryOptimized) {
            "Coalesced Doze DHT & Poisson sync (battery-saving window)"
        } else {
            "Background DHT & Poisson sync active"
        }

        return NotificationCompat.Builder(context, FOREGROUND_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PQChat: Background DHT sync")
            .setContentText(detailText)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    /**
     * Posts a lock-screen-private notification for a received message while stripping
     * [contactName] and plaintext [messagePreview] via [sanitizeNotificationPreview].
     *
     * @param context Android context used to post the notification.
     * @param contactName Contact display name (intentionally omitted from OS notification payload).
     * @param messagePreview Message hint used only to distinguish image vs text previews.
     * @param notificationId Unique Android notification identifier.
     */
    fun showMessageNotification(
        context: Context,
        contactName: String,
        messagePreview: String = DEFAULT_ENCRYPTED_PREVIEW,
        notificationId: Int = (System.currentTimeMillis() % 10000).toInt()
    ) {
        createNotificationChannel(context)

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val safePreview = sanitizeNotificationPreview(messagePreview)
        // Omit raw contact name and plaintext content from OS notification logs (OPSEC)
        @Suppress("UNUSED_VARIABLE")
        val unusedContactName = contactName
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PQChat")
            .setContentText(safePreview)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)

        try {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
        } catch (_: SecurityException) {
            // Permission denied or revoked by user
        }
    }
}
