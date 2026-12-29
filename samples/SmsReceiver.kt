package com.mad.chaukidar

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Telephony

/**
 * Real-time BroadcastReceiver for incoming SIM SMS messages.
 *
 * Catches incoming SMS as soon as the radio delivers it, checks against
 * the blacklist, and immediately sends to [GuardEngine] for on-device scam scanning.
 */
class SmsReceiver : BroadcastReceiver() {
    companion object {
        private val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        /** Android allows a receiver about ten seconds. */
        private const val WORK_MS = 8_000L
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val pendingResult = goAsync()
        val deadline = SystemClock.elapsedRealtime() + WORK_MS
        val appContext = context.applicationContext

        val wakeLock = try {
            (appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager)
                ?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "chaukidar:sms_receiver")
                ?.apply { acquire(10000L) }
        } catch (_: Exception) {
            null
        }

        try {
            executor.execute {
                try {
                    val delivered = HashSet<String>()
                    val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
                    if (!messages.isNullOrEmpty()) {
                        // Group multipart SMS parts by originating address in original PDU sequence order
                        val validMessages = messages.filterNotNull()
                        val bySender = validMessages.groupBy { it.displayOriginatingAddress ?: it.originatingAddress ?: "Unknown" }
                        for ((sender, parts) in bySender) {
                            val fullBody = parts.joinToString("") { it.displayMessageBody ?: it.messageBody ?: "" }
                            if (fullBody.isBlank()) continue
                            val rawTs = parts.firstOrNull()?.timestampMillis ?: 0L
                            val timestamp = if (rawTs > 0) rawTs else System.currentTimeMillis()

                            // Check if sender is in blacklist
                            val isBlocked = BlockManager.isSenderBlocked(appContext, sender)

                            // Dispatch to GuardEngine (runs in background Flutter isolate)
                            delivered += GuardEngine.deliver(
                                appContext,
                                hashMapOf(
                                    "package" to "sms.direct",
                                    "title" to sender,
                                    "content" to fullBody,
                                    "postedAt" to timestamp,
                                    "isBlocked" to isBlocked,
                                    "source" to "sms"
                                )
                            )
                        }
                    }
                    GuardWatchdog.check(appContext)
                    // Android may freeze or kill the process the moment this receiver
                    // is done, and the scan runs elsewhere: stay until it has an answer.
                    fun waiting() = PendingJournal.load(appContext).any { it["id"] in delivered }
                    while (waiting()) {
                        if (SystemClock.elapsedRealtime() >= deadline) {
                            GuardWatchdog.scanSoon(appContext)
                            break
                        }
                        Thread.sleep(250)
                    }
                } catch (_: Exception) {
                    // Never crash inside a system broadcast receiver
                } finally {
                    try {
                        if (wakeLock?.isHeld == true) {
                            wakeLock.release()
                        }
                    } catch (_: Exception) {}
                    pendingResult.finish()
                }
            }
        } catch (_: Exception) {
            try {
                if (wakeLock?.isHeld == true) {
                    wakeLock.release()
                }
            } catch (_: Exception) {}
            pendingResult.finish()
        }
    }
}

