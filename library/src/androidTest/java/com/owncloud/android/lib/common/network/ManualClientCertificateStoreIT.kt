/*
 * Nextcloud Android Library
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: MIT
 */
package com.owncloud.android.lib.common.network

import android.content.Context
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.GeneralSecurityException
import java.security.MessageDigest

@RunWith(AndroidJUnit4::class)
class ManualClientCertificateStoreIT {
    @Test
    fun identitySurvivesCacheClearAndIsIsolatedByHostAndPort() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val host = "mtls-instrumentation.example"
        val port = HTTPS_PORT
        val certificate =
            instrumentation.context.assets.open("client.p12.base64").use {
                Base64.decode(it.readBytes(), Base64.DEFAULT)
            }
        val password = "for-tests-only".toCharArray()
        val store = ManualClientCertificateStore

        try {
            store.remove(context, host, port)
            assertFalse(store.isConfigured(context, host, port))
            store.importCertificate(context, host, port, certificate, password)
            store.clearCache()

            val alias = store.aliasFor(host, port)
            assertTrue(store.isConfigured(context, host, port))
            assertEquals(alias, store.aliasFor(host.uppercase(), port))
            assertNotNull(store.getPrivateKey(context, alias))
            assertEquals(1, store.getCertificateChain(context, alias)?.size)
            assertNull(store.getPrivateKey(context, store.aliasFor("other-instrumentation.example", port)))
            assertNull(store.getPrivateKey(context, store.aliasFor(host, ALTERNATIVE_HTTPS_PORT)))
        } finally {
            password.fill('\u0000')
            certificate.fill(0)
            store.remove(context, host, port)
        }

        assertFalse(store.isConfigured(context, host, port))
        assertNull(store.getPrivateKey(context, store.aliasFor(host, port)))
    }

    @Test
    fun encryptedIdentityCannotBeMovedToAnotherEndpoint() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val host = "mtls-aad-source.example"
        val otherHost = "mtls-aad-target.example"
        val port = HTTPS_PORT
        val certificate =
            instrumentation.context.assets.open("client.p12.base64").use {
                Base64.decode(it.readBytes(), Base64.DEFAULT)
            }
        val password = "for-tests-only".toCharArray()
        val store = ManualClientCertificateStore
        try {
            store.remove(context, host, port)
            store.remove(context, otherHost, port)
            store.importCertificate(context, host, port, certificate, password)
            encryptedFile(context, host, port).copyTo(encryptedFile(context, otherHost, port))
            store.clearCache()
            assertThrows(GeneralSecurityException::class.java) {
                store.getPrivateKey(context, store.aliasFor(otherHost, port))
            }
        } finally {
            password.fill('\u0000')
            certificate.fill(0)
            store.remove(context, host, port)
            store.remove(context, otherHost, port)
        }
    }

    private fun encryptedFile(
        context: Context,
        host: String,
        port: Int
    ): File {
        val digest = MessageDigest.getInstance("SHA-256").digest("$host:$port".toByteArray(Charsets.UTF_8))
        val name = Base64.encodeToString(digest, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return File(context.noBackupFilesDir, "mtls-$name.enc")
    }

    companion object {
        private const val HTTPS_PORT = 443
        private const val ALTERNATIVE_HTTPS_PORT = 8443
    }
}
