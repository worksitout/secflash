package com.example.vault

import android.util.Log
import android.webkit.WebView

/** Sample: a web view that reads files and hands pages an object of the app's code. */
class HelpScreen {
    fun show(web: WebView, token: String) {
        web.settings.javaScriptEnabled = true
        web.settings.allowUniversalAccessFromFileURLs = true
        web.addJavascriptInterface(Bridge(token), "app")
        Log.i("Help", "opened with token $token")
        web.loadUrl("file:///android_asset/help.html")
    }
}
