package com.vpnclientpro3

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val layout = LinearLayout(this)
        layout.orientation = LinearLayout.VERTICAL
        layout.setPadding(32, 64, 32, 32)

        layout.addView(TextView(this).apply {
            text = "VPN Client Pro 3"
            textSize = 26f
        })

        layout.addView(Button(this).apply {
            text = "درخواست مجوز VPN"
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) {
                    startActivityForResult(intent, 1001)
                }
            }
        })

        setContentView(layout)
    }
}
