package com.vpnclientpro3

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private val requestCode = 1001
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 64, 32, 32)
        }
        layout.addView(TextView(this).apply {
            text = "VPN Client Pro 3\n\nنسخه اولیه رابط برنامه"
            textSize = 24f
        })
        layout.addView(TextView(this).apply {
            text = "این نسخه هنوز موتور واقعی Xray ندارد و اتصال VPN برقرار نمی‌کند."
            textSize = 16f
        })
        layout.addView(Button(this).apply {
            text = "درخواست مجوز VPN"
            setOnClickListener {
                val intent = VpnService.prepare(this@MainActivity)
                if (intent != null) startActivityForResult(intent, requestCode)
                else startService(Intent(this@MainActivity, Pro3VpnService::class.java))
            }
        })
        setContentView(layout)
    }
}
