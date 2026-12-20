/*
 * Nextcloud Android Library
 *
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: MIT
 */
package com.owncloud.android.lib.common.network

import java.security.PrivateKey
import java.security.cert.X509Certificate

internal class ManualClientCertificateIdentity(
    val privateKey: PrivateKey,
    certificateChain: Array<X509Certificate>
) {
    private val chain = certificateChain.copyOf()

    fun certificateChain(): Array<X509Certificate> = chain.copyOf()
}
