package dz.mobileshield.simulator

import android.app.Activity
import android.os.Bundle
import android.widget.TextView

/** Harmless QA fixture: displays static labels only; it does not request sensitive permissions,
 * draw overlays, register accessibility services, hide its launcher icon, or collect data. */
class SimulatorActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(TextView(this).apply {
            text = "DZ Mobile Shield – Safe QA Fixture\n\nThis app intentionally performs no suspicious actions.\nUse it to verify normal-app classification and false-positive handling."
            textSize = 18f
            setPadding(32, 48, 32, 32)
        })
    }
}
