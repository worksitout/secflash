package com.example.vault

import android.webkit.WebView

/** Careful version: no file access, no JavaScript, an https page of our own. */
class HelpScreen {
    fun show(web: WebView) {
        web.settings.allowFileAccess = false
        web.settings.javaScriptEnabled = false
        web.loadUrl("https://help.example.com/")
    }
}
