
package com.sentinel.app.ui.theme.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sentinel.app.data.ProjectResponse
import com.sentinel.app.data.RetrofitClient
import com.sentinel.app.BuildConfig
import com.sentinel.app.data.AssessmentResponse
import com.sentinel.app.data.ScanResultsResponse
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import org.json.JSONObject
import retrofit2.HttpException

private val DetailNavy = Color(0xFF142D4E)
private val DetailBlue = Color(0xFF3478D4)
private val DetailBackground = Color(0xFFF5F7FA)
private val DetailMuted = Color(0xFF718096)

private fun requestFailure(error: Exception): String {
    if (error is HttpException) {
        val detail = runCatching {
            JSONObject(error.response()?.errorBody()?.string().orEmpty()).getString("detail")
        }.getOrNull()
        return "HTTP ${error.code()}" + (detail?.let { ": $it" } ?: "")
    }
    return error.message ?: "Request failed"
}

@Composable
fun ProjectDetailScreen(
    project: ProjectResponse,
    onBack: () -> Unit
) {
    var assessments by remember {
        mutableStateOf<List<AssessmentResponse>>(emptyList())
    }
    var isLoading by remember { mutableStateOf(false) }
    var isCreating by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    var assessmentToDelete by remember {
        mutableStateOf<AssessmentResponse?>(null)
    }

    var deletingAssessmentId by remember {
        mutableStateOf<String?>(null)
    }

    var deleteErrorMessage by remember {
        mutableStateOf<String?>(null)
    }

    var scanResult by remember { mutableStateOf<ScanResultsResponse?>(null) }
    var busyText by remember { mutableStateOf("Creating...") }
    val scope = rememberCoroutineScope()
    val api = RetrofitClient.api

    BackHandler(enabled = isCreating) { /* Keep an in-flight POST on this screen. */ }

    fun startAssessment(existing: AssessmentResponse? = null) {
        if (isCreating || isLoading) return
        isCreating = true
        busyText = if (existing == null) "Creating..." else "Starting scan..."
        errorMessage = null
        scope.launch {
            var saved = existing
            try {

                val assessment = existing ?: api.createAssessment(project.id).assessment.also {
                    saved = it
                    assessments = listOf(it) + assessments.filterNot { entry -> entry.id == it.id }
                }

                // Active Scan 시작
                busyText = "Active Scan starting..."

                val scan = api.startAssessmentScan(assessment.id).scan

                assessments = assessments.map {
                    if (it.id == assessment.id) {
                        it.copy(status = scan.status)
                    } else {
                        it
                    }
                }

                // 진단 상태 주기적 조회
                while (true) {
                    val status = api.getScanStatus(scan.id)

                    assessments = assessments.map {
                        if (it.id == assessment.id) {
                            it.copy(status = status.status)
                        } else {
                            it
                        }
                    }

                    busyText = "${status.phase} (${status.progress}%)"

                    when (status.status.lowercase()) {
                        "completed" -> {
                            scanResult = api.getScanResults(scan.id)

                            // Finalize Findings가 Hermes AI 분석과 Finding 저장을 수행합니다.
                            try {
                                busyText = "AI analyzing and finalizing findings..."
                                api.finalizeScanFindings(scan.id).use { /* Response consumed */ }
                            } catch (analysisError: Exception) {
                                errorMessage = "Scan completed, but AI analysis / Findings finalization failed: " +
                                        requestFailure(analysisError)
                                busyText = "Scan completed!"
                                break
                            }

                            // 보고서 기본 데이터는 즉시 저장되고 Hermes 권고 분석은 서버에서 백그라운드 실행됩니다.
                            busyText = "Saving report..."
                            try {
                                val previousReportIds = api.getReports(assessment.id)
                                    .reports.map { it.id }.toSet()

                                // 응답이 유실되더라도 서버에 저장된 새 Report를 찾아 작업을 이어갑니다.
                                val reportId = try {
                                    api.generateReport(assessment.id).reportId
                                } catch (generationError: Exception) {
                                    val createdReport = api.getReports(assessment.id).reports
                                        .firstOrNull { it.id !in previousReportIds }
                                    createdReport?.id ?: throw generationError
                                }

                                while (true) {
                                    val reportStatus = api.getReportStatus(reportId)
                                    when (reportStatus.status.lowercase()) {
                                        "completed" -> {
                                            busyText = "Scan, AI analysis, and report completed!"
                                            errorMessage = null
                                            break
                                        }
                                        "failed" -> {
                                            busyText = "Basic report saved; AI analysis failed."
                                            errorMessage = "Report was saved, but AI remediation analysis failed: " +
                                                    (reportStatus.error ?: "Unknown error")
                                            break
                                        }
                                        else -> {
                                            busyText = "AI report analysis in progress..."
                                            delay(2000)
                                        }
                                    }
                                }
                            } catch (generationError: Exception) {
                                errorMessage = "Report request/status check failed: " + requestFailure(generationError)
                                busyText = "Findings finalized!"
                            }
                            break
                        }


                        "failed" -> {
                            throw IllegalStateException(
                                status.error ?: "Scan execution failed"
                            )
                        }

                        else -> delay(2000)
                    }
                }

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val suffix = if (saved != null) " Assessment saved." else ""
                errorMessage = requestFailure(e) + suffix
            } finally {
                isCreating = false
            }
        }
    }

    fun showAssessmentUrls(assessmentId: String) {
        if (isCreating || isLoading) return
        errorMessage = null
        isCreating = true
        busyText = "Loading results..."
        scope.launch {
            try {
                val scan = api.getLatestScan(assessmentId).scan
                if (scan != null && scan.resultsReady) {
                    scanResult = api.getScanResults(scan.id)
                } else {
                    errorMessage = "No saved Spider results yet."
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                errorMessage = requestFailure(e)
            } finally {
                isCreating = false
            }
        }
    }

    fun loadAssessments() {
        scope.launch {
            isLoading = true
            errorMessage = null

            try {
                assessments = RetrofitClient.api
                    .getAssessments(project.id)
                    .assessments
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                errorMessage = "Failed to load assessments: ${requestFailure(e)}"
            } finally {
                isLoading = false
            }
        }
    }

    LaunchedEffect(project.id) {
        loadAssessments()
    }


    scanResult?.let { result ->
        AlertDialog(
            onDismissRequest = { scanResult = null },
            title = {
                Text("Discovered URLs (${result.totalUrls})")
            },
            text = {
                LazyColumn(
                    modifier = Modifier.heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (result.discoveredUrls.isEmpty()) {
                        item {
                            Text("No new URLs were found.")
                        }
                    }

                    items(result.discoveredUrls) { url ->
                        Text(url, fontSize = 13.sp)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { scanResult = null }) {
                    Text("Close")
                }
            }
        )
    }


    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(DetailBackground)
            .padding(20.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            IconButton(onClick = onBack, enabled = !isCreating) {
                Icon(
                    Icons.Default.ArrowBack,
                    contentDescription = "Back",
                    tint = DetailNavy
                )
            }

            Column {
                Text(
                    "Project Details",
                    fontSize = 23.sp,
                    fontWeight = FontWeight.Bold,
                    color = DetailNavy
                )
                Text(
                    "Project overview and assessment history",
                    fontSize = 12.sp,
                    color = DetailMuted
                )
            }
        }

        Spacer(Modifier.height(20.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = Color.White
            )
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    project.name,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    color = DetailNavy
                )

                Text(
                    project.targetUrl,
                    fontSize = 13.sp,
                    color = DetailMuted
                )

                HorizontalDivider(color = DetailBackground)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Project Status", color = DetailMuted)
                    Text(
                        project.status,
                        color = Color(0xFF168653),
                        fontWeight = FontWeight.SemiBold
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Total Assessments", color = DetailMuted)
                    Text(
                        assessments.size.toString(),
                        color = DetailNavy,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        Spacer(Modifier.height(20.dp))

        Button(
            modifier = Modifier.fillMaxWidth(),
            enabled = !isCreating && !isLoading,
            onClick = { startAssessment() },
            colors = ButtonDefaults.buttonColors(
                containerColor = DetailBlue
            )
        ) {
            if (isCreating) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    color = Color.White,
                    strokeWidth = 2.dp
                )
                Spacer(Modifier.width(8.dp))
                Text(busyText)
            } else {
                Icon(Icons.Default.PlayArrow, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("New Assessment")
            }
        }

        Spacer(Modifier.height(24.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "Assessment History",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = DetailNavy
            )

            IconButton(
                onClick = { loadAssessments() },
                enabled = !isLoading && !isCreating
            ) {
                Icon(
                    Icons.Default.Refresh,
                    contentDescription = "Refresh",
                    tint = DetailBlue
                )
            }
        }

        errorMessage?.let {
            Text(
                it,
                color = Color.Red,
                fontSize = 12.sp
            )
        }

        when {
            isLoading -> {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator()
                }
            }

            assessments.isEmpty() -> {
                Text(
                    "No assessments have been created yet.",
                    color = DetailMuted,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(vertical = 16.dp)
                )
            }

            else -> {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(
                        assessments,
                        key = { it.id }
                    ) { assessment ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            colors = CardDefaults.cardColors(
                                containerColor = Color.White
                            )
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Text(
                                    "Assessment ${assessment.id.take(8)}",
                                    color = DetailNavy,
                                    fontWeight = FontWeight.SemiBold
                                )

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        "Status: ${assessment.status}",
                                        color = DetailBlue,
                                        fontSize = 13.sp
                                    )

                                    IconButton(
                                        onClick = {
                                            deleteErrorMessage = null
                                            assessmentToDelete = assessment
                                        },
                                        enabled = !isCreating &&
                                                deletingAssessmentId == null &&
                                                !assessment.status.equals("Running", ignoreCase = true)
                                    ) {
                                        Icon(
                                            Icons.Default.Delete,
                                            contentDescription = "Delete Assessment",
                                            tint = Color(0xFFD64545)
                                        )
                                    }
                                }

                                if (BuildConfig.CLIENT_SPIDER_FIXTURE && assessment.status in listOf("Pending", "Failed")) {
                                    TextButton(enabled = !isCreating, onClick = { startAssessment(assessment) }) {
                                        Text("Start scan")
                                    }
                                } else if (assessment.status in listOf("Running", "Completed")) {
                                    TextButton(enabled = !isCreating, onClick = { showAssessmentUrls(assessment.id) }) {
                                        Text("View URLs")
                                    }
                                }

                                assessment.createdAt?.let {
                                    Text(
                                        "Created: $it",
                                        color = DetailMuted,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    assessmentToDelete?.let { assessment ->
        AlertDialog(
            onDismissRequest = {
                if (deletingAssessmentId == null) {
                    assessmentToDelete = null
                    deleteErrorMessage = null
                }
            },
            title = {
                Text("Delete Assessment?")
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Assessment ${assessment.id.take(8)} and its associated Findings, Reports, Scan Jobs, and Agent Tasks will be permanently deleted."
                    )

                    deleteErrorMessage?.let {
                        Text(
                            text = it,
                            color = MaterialTheme.colorScheme.error,
                            fontSize = 12.sp
                        )
                    }

                    if (deletingAssessmentId == assessment.id) {
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = deletingAssessmentId == null,
                    onClick = {
                        scope.launch {
                            deletingAssessmentId = assessment.id
                            deleteErrorMessage = null

                            try {
                                api.deleteAssessment(assessment.id)

                                assessments = assessments.filterNot {
                                    it.id == assessment.id
                                }

                                assessmentToDelete = null
                                deleteErrorMessage = null
                                scanResult = null

                            } catch (e: Exception) {
                                deleteErrorMessage = requestFailure(e)
                            } finally {
                                deletingAssessmentId = null
                            }
                        }
                    }
                ) {
                    Text(
                        if (deletingAssessmentId == assessment.id) {
                            "Deleting..."
                        } else {
                            "Delete"
                        },
                        color = Color.Red
                    )
                }
            },
            dismissButton = {
                TextButton(
                    enabled = deletingAssessmentId == null,
                    onClick = {
                        assessmentToDelete = null
                        deleteErrorMessage = null
                    }
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}


