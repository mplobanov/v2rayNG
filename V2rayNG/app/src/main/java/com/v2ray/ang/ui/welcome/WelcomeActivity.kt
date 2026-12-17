package com.v2ray.ang.ui.welcome

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.mgmt.MgmtUpdater
import com.v2ray.ang.ui.base.BaseComponentActivity
import com.v2ray.ang.ui.main.MainActivity
import com.v2ray.ang.util.LogUtil

/**
 * First run of a managed install, and the target of the invite page's "Open the app" link
 * ("familyvpn://invite/<code>"): from "just installed" to a running VPN with as few decisions
 * as possible.
 */
class WelcomeActivity : BaseComponentActivity() {
    private val viewModel: WelcomeViewModel by viewModels()

    private val vpnConsent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) startVpn()
        }

    // The VPN works without notifications, so the answer does not matter here.
    private val notificationConsent =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { requestVpnStart() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) viewModel.onInviteLink(intent?.dataString)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        viewModel.onInviteLink(intent.dataString)
    }

    override fun onStart() {
        super.onStart()
        viewModel.onShown(true)
    }

    override fun onStop() {
        viewModel.onShown(false)
        super.onStop()
    }

    @Composable
    override fun ScreenContent() {
        val state by viewModel.state.collectAsStateWithLifecycle()
        LaunchedEffect(state.closed) {
            if (state.closed) close()
        }
        WelcomeScreen(state = state, onAction = ::onAction)
    }

    private fun onAction(action: WelcomeAction) {
        when (action) {
            WelcomeAction.StartVpn -> askNotificationsThenStart()
            WelcomeAction.AllowUpdates -> openInstallPermission()
            else -> viewModel.onAction(action)
        }
    }

    private fun askNotificationsThenStart() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationConsent.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            requestVpnStart()
        }
    }

    private fun requestVpnStart() {
        if (!SettingsManager.isVpnMode()) {
            startVpn()
            return
        }
        val consent = VpnService.prepare(this)
        if (consent == null) startVpn() else vpnConsent.launch(consent)
    }

    private fun startVpn() {
        LauncherManager.startService(this)
        viewModel.onAction(WelcomeAction.StartVpn)
    }

    private fun openInstallPermission() {
        val settings = MgmtUpdater.permissionIntent(this)
        try {
            if (settings != null) startActivity(settings)
        } catch (e: ActivityNotFoundException) {
            LogUtil.w(AppConfig.TAG, "Welcome: this phone has no screen for the install permission", e)
            viewModel.onAction(WelcomeAction.SkipUpdates)
        }
    }

    private fun close() {
        // Brings the main screen forward, or opens it when a link started this one.
        startActivity(Intent(this, MainActivity::class.java))
        finish()
    }
}

@Composable
fun WelcomeScreen(state: WelcomeUiState, onAction: (WelcomeAction) -> Unit) {
    val device = state.deviceName
    val title = stringResource(
        when (state.step) {
            WelcomeStep.CONNECTING -> R.string.welcome_connecting_title
            WelcomeStep.WAITING_APPROVAL -> R.string.welcome_waiting_title
            WelcomeStep.BLOCKED -> R.string.welcome_blocked_title
            WelcomeStep.PREPARING -> R.string.welcome_preparing_title
            WelcomeStep.READY -> R.string.welcome_ready_title
            WelcomeStep.STARTING -> R.string.welcome_starting_title
            WelcomeStep.UPDATES -> R.string.welcome_updates_title
            WelcomeStep.DONE -> R.string.welcome_done_title
        }
    )
    val text = when (state.step) {
        WelcomeStep.CONNECTING -> stringResource(R.string.welcome_connecting_text)
        WelcomeStep.WAITING_APPROVAL ->
            if (state.problem == WelcomeProblem.INVITE_UNUSABLE) stringResource(R.string.welcome_invite_unusable, device)
            else stringResource(R.string.welcome_waiting_text, device)

        WelcomeStep.BLOCKED -> stringResource(R.string.welcome_blocked_text)
        WelcomeStep.PREPARING -> stringResource(R.string.welcome_preparing_text)
        WelcomeStep.READY -> stringResource(R.string.welcome_ready_text)
        WelcomeStep.STARTING -> stringResource(R.string.welcome_starting_text)
        WelcomeStep.UPDATES -> stringResource(R.string.welcome_updates_text)
        WelcomeStep.DONE -> stringResource(R.string.welcome_done_text)
    }
    val problem = when (state.problem) {
        WelcomeProblem.NO_CONNECTION -> stringResource(R.string.welcome_no_connection)
        WelcomeProblem.SETTINGS_LATE -> stringResource(R.string.welcome_settings_late)
        WelcomeProblem.VPN_NOT_STARTED -> stringResource(R.string.welcome_vpn_not_started)
        WelcomeProblem.NONE, WelcomeProblem.INVITE_UNUSABLE -> null
    }
    val busy = state.step == WelcomeStep.CONNECTING || state.step == WelcomeStep.PREPARING || state.step == WelcomeStep.STARTING

    Scaffold { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp, vertical = 32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                text = stringResource(R.string.app_name),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(24.dp))
            if (busy) CircularProgressIndicator(modifier = Modifier.size(40.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.headlineSmall,
                textAlign = TextAlign.Center,
                // The steps change by themselves: a screen reader has to say the new one.
                modifier = Modifier.semantics {
                    heading()
                    liveRegion = LiveRegionMode.Polite
                },
            )
            Text(text = text, style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
            if (problem != null) {
                Text(
                    text = problem,
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center,
                )
            }
            Spacer(Modifier.height(8.dp))
            when (state.step) {
                WelcomeStep.READY -> PrimaryButton(R.string.welcome_turn_on) { onAction(WelcomeAction.StartVpn) }
                WelcomeStep.UPDATES -> {
                    PrimaryButton(R.string.welcome_allow_updates) { onAction(WelcomeAction.AllowUpdates) }
                    TextButton(onClick = { onAction(WelcomeAction.SkipUpdates) }) { Text(stringResource(R.string.welcome_later)) }
                }

                WelcomeStep.DONE -> PrimaryButton(R.string.welcome_done_button) { onAction(WelcomeAction.Close) }
                WelcomeStep.WAITING_APPROVAL -> RetryButton(onAction)
                WelcomeStep.CONNECTING, WelcomeStep.PREPARING -> if (problem != null) RetryButton(onAction)
                WelcomeStep.BLOCKED, WelcomeStep.STARTING -> Unit
            }
            Spacer(Modifier.height(24.dp))
            Text(
                text = stringResource(R.string.welcome_notice),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (state.step != WelcomeStep.DONE) {
                TextButton(onClick = { onAction(WelcomeAction.Close) }) { Text(stringResource(R.string.welcome_skip)) }
            }
        }
    }
}

@Composable
private fun PrimaryButton(@StringRes label: Int, onClick: () -> Unit) {
    Button(onClick = onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(text = stringResource(label), style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun RetryButton(onAction: (WelcomeAction) -> Unit) {
    OutlinedButton(onClick = { onAction(WelcomeAction.Retry) }, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
        Text(text = stringResource(R.string.welcome_retry), style = MaterialTheme.typography.titleMedium)
    }
}
