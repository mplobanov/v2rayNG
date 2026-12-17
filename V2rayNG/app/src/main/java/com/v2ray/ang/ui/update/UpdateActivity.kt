package com.v2ray.ang.ui.update

import android.content.ActivityNotFoundException
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.handler.mgmt.MgmtUpdater
import com.v2ray.ang.ui.base.BaseComponentActivity
import com.v2ray.ang.ui.compose.AppTopBar
import com.v2ray.ang.ui.compose.NavigationBarsSpacer
import com.v2ray.ang.util.LogUtil

/**
 * Opened from the updater's notification: lets the person allow updates, or start the one the
 * system would not install without them.
 */
class UpdateActivity : BaseComponentActivity() {
    private val viewModel: UpdateViewModel by viewModels()

    override fun onStart() {
        super.onStart()
        // While the screen is visible the system's confirmation dialog may be shown directly.
        MgmtUpdater.updateScreenVisible = true
    }

    override fun onStop() {
        MgmtUpdater.updateScreenVisible = false
        super.onStop()
    }

    @Composable
    override fun ScreenContent() {
        val state by viewModel.state.collectAsStateWithLifecycle()
        UpdateScreen(
            state = state,
            onBackClick = { finish() },
            onAction = { action ->
                when (action) {
                    UpdateAction.Allow -> openInstallPermission()
                    UpdateAction.Install -> viewModel.install()
                }
            },
        )
    }

    private fun openInstallPermission() {
        val settings = MgmtUpdater.permissionIntent(this)
        try {
            if (settings != null) startActivity(settings)
        } catch (e: ActivityNotFoundException) {
            LogUtil.w(AppConfig.TAG, "Update: this phone has no screen for the install permission", e)
        }
    }
}

@Composable
fun UpdateScreen(state: UpdateUiState, onBackClick: () -> Unit, onAction: (UpdateAction) -> Unit) {
    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = { AppTopBar(title = stringResource(R.string.title_update), onBackClick = onBackClick) }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (state.stage != UpdateStage.UP_TO_DATE && state.versionName.isNotBlank()) {
                Text(
                    text = stringResource(R.string.update_available, state.versionName),
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.semantics { heading() },
                )
            }
            val text = when (state.stage) {
                UpdateStage.UP_TO_DATE -> stringResource(R.string.update_none)
                UpdateStage.NEEDS_PERMISSION -> stringResource(R.string.update_permission_text)
                UpdateStage.AVAILABLE -> when (state.wait) {
                    UpdateWait.SCREEN_OFF -> stringResource(R.string.update_waiting_screen_off)
                    UpdateWait.UNMETERED -> stringResource(R.string.update_waiting_unmetered)
                    UpdateWait.NONE -> stringResource(R.string.update_ready_text)
                }

                UpdateStage.DOWNLOADING -> stringResource(R.string.update_downloading, state.percent)
                UpdateStage.INSTALLING -> stringResource(R.string.update_installing)
                UpdateStage.FAILED -> stringResource(R.string.update_failed, state.error)
            }
            Text(text = text, style = MaterialTheme.typography.bodyLarge)
            when (state.stage) {
                UpdateStage.DOWNLOADING, UpdateStage.INSTALLING -> LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                UpdateStage.NEEDS_PERMISSION -> Button(
                    onClick = { onAction(UpdateAction.Allow) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                ) { Text(stringResource(R.string.welcome_allow_updates), style = MaterialTheme.typography.titleMedium) }

                UpdateStage.AVAILABLE, UpdateStage.FAILED -> Button(
                    onClick = { onAction(UpdateAction.Install) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                ) { Text(stringResource(R.string.update_install_button), style = MaterialTheme.typography.titleMedium) }

                UpdateStage.UP_TO_DATE -> Unit
            }
            NavigationBarsSpacer()
        }
    }
}
