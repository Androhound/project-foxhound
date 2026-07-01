/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.mozilla.fenix.taint

import mozilla.components.concept.engine.webextension.WebExtensionRuntime
import mozilla.components.support.base.log.logger.Logger

object TaintExportFeature {
    private val logger = Logger("TaintExport")

    private const val EXTENSION_ID = "taint-exporter@sap.com"
    private const val EXTENSION_URL = "resource://android/assets/web_extensions/taint-exporter/"

    fun install(runtime: WebExtensionRuntime) {
        runtime.installBuiltInWebExtension(
            EXTENSION_ID,
            EXTENSION_URL,
            onSuccess = {
                logger.debug("Installed Taint Export webextension: ${it.id}")
            },
            onError = { throwable ->
                logger.error("Failed to install Taint Export webextension", throwable)
            },
        )
    }
}
