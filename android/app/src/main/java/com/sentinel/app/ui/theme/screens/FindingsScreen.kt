
package com.sentinel.app.ui.theme.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sentinel.app.data.RetrofitClient
import com.sentinel.app.data.StoredZapAlert
import kotlinx.coroutines.CancellationException

private val FindingNavy = Color(0xFF142D4E)
private val FindingBlue = Color(0xFF3478D4)
private val FindingBackground = Color(0xFFF5F7FA)
private val FindingMuted = Color(0xFF718096)

private data class Finding(
    val id: String,
    val title: String,
    val severity: String,
    val url: String,
    val description: String,
    val evidence: String,
    val status: String = "Unconfirmed",
    val assessmentId: String,
    val assessmentDate: String
)

private fun StoredZapAlert.toFinding(
    id: String,
    assessmentId: String,
    assessmentDate: String
): Finding {
    return Finding(
        id = id,
        title = alert?.takeIf { it.isNotBlank() }
            ?: name?.takeIf { it.isNotBlank() }
            ?: "Unnamed alert",
        severity = risk?.takeIf { it.isNotBlank() }
            ?: "Unknown",
        url = url.orEmpty(),
        description = description.orEmpty(),
        evidence = evidence.orEmpty(),
        assessmentId = assessmentId,
        assessmentDate = assessmentDate
    )
}

@Composable
fun FindingsScreen() {
    var findings by remember {
        mutableStateOf<List<Finding>>(emptyList())
    }

    var selectedFilter by remember {
        mutableStateOf("All")
    }

    var assessmentOptions by remember {
        mutableStateOf<List<Pair<String, String>>>(emptyList())
    }

    var selectedAssessmentId by remember {
        mutableStateOf<String?>(null)
    }

    var assessmentMenuExpanded by remember {
        mutableStateOf(false)
    }

    var selectedFinding by remember {
        mutableStateOf<Finding?>(null)
    }

    var isLoading by remember {
        mutableStateOf(true)
    }

    var errorMessage by remember {
        mutableStateOf<String?>(null)
    }

    var refreshKey by remember {
        mutableIntStateOf(0)
    }

    val filters = listOf(
        "All", "High", "Medium", "Low", "Informational"
    )

    LaunchedEffect(refreshKey) {
        isLoading = true
        errorMessage = null

        try {
            val api = RetrofitClient.api
            val collected = mutableListOf<Finding>()
            val loadedAssessments = mutableListOf<Pair<String, String>>()

            val projects = api.getProjects().projects

            var failedCount = 0

            for (project in projects) {
                val assessments =
                    api.getAssessments(project.id).assessments

                for (assessment in assessments) {
                    loadedAssessments.add(
                        assessment.id to (assessment.createdAt ?: "Date unavailable")
                    )
                    try {
                        // Assessment ID로 최신 Scan 조회
                        val latestScan =
                            api.getLatestScan(assessment.id).scan

                        if (latestScan == null || !latestScan.resultsReady) {
                            continue
                        }

                        // Scan ID로 진단 결과 조회
                        val results = api.getScanResults(latestScan.id)

                        val alerts = results.zapAlerts.orEmpty()

                        alerts.forEachIndexed { index, alert ->
                            collected.add(
                                alert.toFinding(
                                    id = "${latestScan.id}-$index",
                                    assessmentId = assessment.id,
                                    assessmentDate = assessment.createdAt ?: "Unknown"
                                )
                            )
                        }

                        println(
                            "Assessment ${assessment.id}: " +
                                    "${alerts.size} alerts collected"
                        )

                    } catch (e: CancellationException) {
                        throw e

                    } catch (e: Exception) {
                        failedCount++

                        println(
                            "Findings load failed: " +
                                    "assessment=${assessment.id}, " +
                                    "error=${e.message}"
                        )

                        continue
                    }
                }
            }

            findings = collected
            assessmentOptions = loadedAssessments.distinctBy { it.first }

            if (selectedAssessmentId != null &&
                assessmentOptions.none { it.first == selectedAssessmentId }
            ) {
                selectedAssessmentId = null
            }

            if (failedCount > 0) {
                errorMessage = "$failedCount assessment(s) failed to load."
            }

        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            errorMessage = e.message ?: "Failed to load findings"
        } finally {
            isLoading = false
        }
    }

    val assessmentFindings = selectedAssessmentId?.let { assessmentId ->
        findings.filter { it.assessmentId == assessmentId }
    } ?: findings

    val filteredFindings = if (selectedFilter == "All") {
        assessmentFindings
    } else {
        assessmentFindings.filter {
            it.severity.equals(selectedFilter, ignoreCase = true)
        }
    }

    val highCount = assessmentFindings.count {
        it.severity.equals("High", true)
    }

    val mediumCount = assessmentFindings.count {
        it.severity.equals("Medium", true)
    }

    val lowCount = assessmentFindings.count {
        it.severity.equals("Low", true)
    }

    val infoCount = assessmentFindings.count {
        it.severity.equals("Informational", true)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(FindingBackground)
            .padding(20.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "Findings",
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold,
                color = FindingNavy
            )

            IconButton(
                onClick = {
                    // 화면 재진입 시 최신 데이터 조회
                    refreshKey++
                }
            ) {
                Icon(
                    Icons.Default.Refresh,
                    contentDescription = "Refresh",
                    tint = FindingBlue
                )
            }
        }

        Spacer(Modifier.height(5.dp))

        Text(
            "Security vulnerabilities and assessment results",
            fontSize = 13.sp,
            color = FindingMuted
        )

        Spacer(Modifier.height(20.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = FindingNavy
            )
        ) {
            Column(
                modifier = Modifier.padding(20.dp)
            ) {
                Text(
                    "TOTAL FINDINGS",
                    color = Color.LightGray,
                    fontSize = 11.sp
                )

                Spacer(Modifier.height(6.dp))

                Text(
                    assessmentFindings.size.toString(),
                    color = Color.White,
                    fontSize = 32.sp,
                    fontWeight = FontWeight.Bold
                )

                Spacer(Modifier.height(16.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    SeverityCount("High", highCount)
                    SeverityCount("Medium", mediumCount)
                    SeverityCount("Low", lowCount)
                    SeverityCount("Info", infoCount)
                }
            }
        }

        Spacer(Modifier.height(22.dp))

        Text(
            "Assessment",
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            color = FindingNavy
        )

        Spacer(Modifier.height(6.dp))

        Box(modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = { assessmentMenuExpanded = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                val selectedLabel = selectedAssessmentId?.let { id ->
                    assessmentOptions.firstOrNull { it.first == id }?.let {
                        "Assessment ${it.first.take(8)} · ${it.second.take(10)}"
                    }
                } ?: "All Assessments"
                Text(selectedLabel, modifier = Modifier.weight(1f))
                Text("▼")
            }

            DropdownMenu(
                expanded = assessmentMenuExpanded,
                onDismissRequest = { assessmentMenuExpanded = false },
                modifier = Modifier.fillMaxWidth(0.88f)
            ) {
                DropdownMenuItem(
                    text = { Text("All Assessments (${findings.size})") },
                    onClick = {
                        selectedAssessmentId = null
                        assessmentMenuExpanded = false
                    }
                )
                assessmentOptions.forEach { (id, date) ->
                    val count = findings.count { it.assessmentId == id }
                    DropdownMenuItem(
                        text = {
                            Text("Assessment ${id.take(8)} · ${date.take(10)} ($count)")
                        },
                        onClick = {
                            selectedAssessmentId = id
                            assessmentMenuExpanded = false
                        }
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))

        Text(
            "Vulnerability List",
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            color = FindingNavy
        )

        Spacer(Modifier.height(12.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            filters.forEach { filter ->
                FilterChip(
                    selected = selectedFilter == filter,
                    onClick = { selectedFilter = filter },
                    label = {
                        Text(filter, fontSize = 10.sp)
                    },
                    modifier = Modifier.weight(1f),
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = FindingBlue,
                        selectedLabelColor = Color.White
                    )
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        if (errorMessage != null && findings.isNotEmpty()) {
            Text(
                errorMessage!!,
                color = Color(0xFFC28A24),
                fontSize = 12.sp
            )
        }

        when {

            isLoading -> {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator()
                }
            }

            errorMessage != null && findings.isEmpty() -> {
                Text(
                    errorMessage!!,
                    color = Color.Red,
                    fontSize = 12.sp
                )
            }

            assessmentFindings.isEmpty() -> {
                Text(
                    if (selectedAssessmentId == null) {
                        "No stored ZAP alerts found."
                    } else {
                        "No findings were found for this Assessment."
                    },
                    color = FindingMuted,
                    fontSize = 13.sp
                )
            }

            else -> {
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(bottom = 16.dp)
                ) {
                    items(
                        filteredFindings,
                        key = { it.id }
                    ) { finding ->
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            colors = CardDefaults.cardColors(
                                containerColor = Color.White
                            ),
                            onClick = {
                                selectedFinding = finding
                            }
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text(
                                            finding.title,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = FindingNavy
                                        )

                                        Text(
                                            "Assessment: ${finding.assessmentId.take(8)}",
                                            fontSize = 10.sp,
                                            color = FindingBlue
                                        )
                                    }

                                    SeverityBadge(finding.severity)
                                }

                                Text(
                                    finding.description.ifBlank {
                                        "No description available."
                                    },
                                    fontSize = 12.sp,
                                    color = FindingMuted,
                                    lineHeight = 18.sp
                                )

                                HorizontalDivider(
                                    color = FindingBackground
                                )

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        "Validation",
                                        fontSize = 11.sp,
                                        color = FindingMuted
                                    )

                                    Text(
                                        finding.status,
                                        fontSize = 11.sp,
                                        color = FindingBlue,
                                        fontWeight = FontWeight.Medium
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    selectedFinding?.let { finding ->
        AlertDialog(
            onDismissRequest = {
                selectedFinding = null
            },
            title = {
                Text(
                    finding.title,
                    color = FindingNavy
                )
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    SeverityBadge(finding.severity)

                    Text("Validation: ${finding.status}")

                    Text("Assessment ID: ${finding.assessmentId}")
                    Text("Assessment Date: ${finding.assessmentDate}")

                    Text("URL: ${finding.url.ifBlank { "N/A" }}")

                    Text(
                        finding.description.ifBlank {
                            "No description available."
                        }
                    )

                    Text(
                        "Evidence",
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        finding.evidence.ifBlank {
                            "No evidence available."
                        },
                        fontSize = 12.sp
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = { selectedFinding = null }
                ) {
                    Text("Close")
                }
            }
        )
    }
}

@Composable
private fun SeverityCount(
    label: String,
    count: Int
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            count.toString(),
            color = Color.White,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold
        )

        Text(
            label,
            color = Color.LightGray,
            fontSize = 10.sp
        )
    }
}

@Composable
private fun SeverityBadge(severity: String) {
    val color = when (severity.lowercase()) {
        "high" -> Color(0xFFE88A38)
        "medium" -> Color(0xFFC99A24)
        "low" -> Color(0xFF278B68)
        "informational" -> Color(0xFF3478D4)
        else -> Color.Gray
    }

    Surface(
        color = color.copy(alpha = 0.12f),
        shape = RoundedCornerShape(8.dp)
    ) {
        Text(
            severity,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(
                horizontal = 10.dp,
                vertical = 6.dp
            )
        )
    }
}
