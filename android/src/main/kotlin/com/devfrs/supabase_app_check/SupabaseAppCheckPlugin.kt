package com.devfrs.supabase_app_check

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result

/** Play Integrity Standard API: prepare the token provider once, then one token per request hash. */
class SupabaseAppCheckPlugin :
    FlutterPlugin,
    MethodCallHandler {
    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private var tokenProvider: StandardIntegrityTokenProvider? = null

    override fun onAttachedToEngine(flutterPluginBinding: FlutterPlugin.FlutterPluginBinding) {
        context = flutterPluginBinding.applicationContext
        channel = MethodChannel(flutterPluginBinding.binaryMessenger, "supabase_app_check")
        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(
        call: MethodCall,
        result: Result
    ) {
        when (call.method) {
            "prepareIntegrityToken" -> {
                val request = PrepareIntegrityTokenRequest.builder()
                    .setCloudProjectNumber(call.argument<Number>("cloudProjectNumber")!!.toLong())
                    .build()
                IntegrityManagerFactory.createStandard(context)
                    .prepareIntegrityToken(request)
                    .addOnSuccessListener { provider ->
                        tokenProvider = provider
                        result.success(null)
                    }
                    .addOnFailureListener { fail(result, it) }
            }
            "requestIntegrityToken" -> {
                // Not prepared yet: same code as an expired provider, so Dart prepares and retries.
                val provider = tokenProvider ?: return result.error(
                    StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID.toString(),
                    "The integrity token provider is not prepared.",
                    null
                )
                val request = StandardIntegrityTokenRequest.builder()
                    .setRequestHash(call.argument<String>("requestHash")!!)
                    .build()
                provider.request(request)
                    .addOnSuccessListener { result.success(it.token()) }
                    .addOnFailureListener { fail(result, it) }
            }
            else -> result.notImplemented()
        }
    }

    // The code is StandardIntegrityErrorCode as a string ("-19"), so Dart can react to it.
    private fun fail(
        result: Result,
        e: Exception
    ) {
        val code = (e as? StandardIntegrityException)?.errorCode?.toString() ?: "INTERNAL_ERROR"
        result.error(code, e.message, null)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
    }
}
