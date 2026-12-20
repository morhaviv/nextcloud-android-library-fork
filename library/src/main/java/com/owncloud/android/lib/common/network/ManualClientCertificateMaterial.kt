/*
 * Nextcloud Android Library
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: MIT
 */
package com.owncloud.android.lib.common.network

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.Certificate
import java.security.cert.X509Certificate

internal object ManualClientCertificateMaterial {
    private const val ENTRY_ALIAS = "client"
    private val internalPassword = CharArray(0)

    fun normalize(
        original: ByteArray,
        password: CharArray
    ): ByteArray {
        val source =
            KeyStore.getInstance("PKCS12").apply {
                load(ByteArrayInputStream(original), password)
            }
        val aliases = source.aliases().toList().filter(source::isKeyEntry)
        if (aliases.size != 1) {
            throw GeneralSecurityException("PKCS#12 must contain exactly one private key")
        }
        val protection = KeyStore.PasswordProtection(password)
        val entry =
            try {
                source.getEntry(aliases.single(), protection) as? KeyStore.PrivateKeyEntry
                    ?: throw GeneralSecurityException("PKCS#12 entry is not a private key")
            } finally {
                protection.destroy()
            }
        val chain = validateChain(entry.certificateChain)
        val normalized =
            KeyStore.getInstance("PKCS12").apply {
                load(null, internalPassword)
                setKeyEntry(ENTRY_ALIAS, entry.privateKey, internalPassword, chain)
            }
        return ByteArrayOutputStream().use {
            normalized.store(it, internalPassword)
            it.toByteArray()
        }
    }

    fun read(normalized: ByteArray): ManualClientCertificateIdentity {
        val store =
            KeyStore.getInstance("PKCS12").apply {
                load(ByteArrayInputStream(normalized), internalPassword)
            }
        val storedEntry = store.getEntry(ENTRY_ALIAS, KeyStore.PasswordProtection(internalPassword))
        val entry =
            storedEntry as? KeyStore.PrivateKeyEntry
                ?: throw GeneralSecurityException("Stored identity is missing its private key")
        return ManualClientCertificateIdentity(entry.privateKey, validateChain(entry.certificateChain))
    }

    private fun validateChain(chain: Array<Certificate>): Array<X509Certificate> {
        if (chain.isEmpty()) {
            throw GeneralSecurityException("No X.509 certificate chain in PKCS#12")
        }
        val certificates =
            chain
                .map {
                    it as? X509Certificate ?: throw GeneralSecurityException("Non-X.509 certificate in PKCS#12")
                }.toTypedArray()
        certificates.first().checkValidity()
        return certificates
    }
}
