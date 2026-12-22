package com.sentinel.app.ui.theme.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val AgentNavy = Color(0xFF142D4E)
private val AgentBlue = Color(0xFF3478D4)
private val AgentBackground = Color(0xFFF5F7FA)
private val AgentMuted = Color(0xFF718096)
private val AgentGreen = Color(0xFF168653)

private data class AgentInfo(
    val name: String,
    val role: String,
    val description: String,
    val icon: ImageVector
)

private val agentList = listOf(
    AgentInfo(
        "Orchestrator",
        "Central Coordinator",
        "Coordinates agents and manages the assessment workflow.",
        Icons.Default.Hub
    ),
    AgentInfo(
        "Planner Agent",
        "Assessment Planning",
        "Analyzes the request and creates an assessment plan.",
        Icons.Default.Assignment
    ),
    AgentInfo(
        "Recon Agent",
        "Reconnaissance",
        "Collects target information and identifies the attack surface.",
        Icons.Default.Search
    ),
    AgentInfo(
        "Analysis Agent",
        "Vulnerability Analysis",
        "Analyzes scan results and identifies potential vulnerabilities.",
        Icons.Default.BugReport
    ),
    AgentInfo(
        "Validation Agent",
        "Evidence Validation",
        "Reviews findings and checks supporting evidence.",
        Icons.Default.VerifiedUser
    )
)

@Composable
fun AgentsScreen() {

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(AgentBackground)
            .padding(20.dp)
    ) {

        // Header
        Text(
            "Agents",
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
            color = AgentNavy
        )

        Spacer(Modifier.height(5.dp))

        Text(
            "Manage your AI assessment agents",
            fontSize = 13.sp,
            color = AgentMuted
        )

        Spacer(Modifier.height(24.dp))

        // Summary Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = AgentNavy
            )
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        "REGISTERED AGENTS",
                        color = Color.LightGray,
                        fontSize = 11.sp
                    )

                    Spacer(Modifier.height(8.dp))

                    Text(
                        "05",
                        color = Color.White,
                        fontSize = 30.sp,
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        "All agents initialized",
                        color = Color.LightGray,
                        fontSize = 12.sp
                    )
                }

                Icon(
                    Icons.Default.Hub,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(42.dp)
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        // Agent Monitor Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "Agent Monitor",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = AgentNavy
            )

            Text(
                "5 Agents",
                fontSize = 12.sp,
                color = AgentBlue
            )
        }

        Spacer(Modifier.height(12.dp))

        // Agent List
        LazyColumn(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(bottom = 16.dp)
        ) {
            items(agentList) { agent ->

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = Color.White
                    )
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {

                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = Color(0xFFEAF1FC)
                            ) {
                                Icon(
                                    agent.icon,
                                    contentDescription = null,
                                    tint = AgentBlue,
                                    modifier = Modifier.padding(12.dp)
                                        .size(24.dp)
                                )
                            }

                            Column(
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    agent.name,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = AgentNavy
                                )

                                Text(
                                    agent.role,
                                    fontSize = 11.sp,
                                    color = AgentMuted
                                )
                            }

                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = Color(0xFFEAF6EF)
                            ) {
                                Text(
                                    "Idle",
                                    color = AgentGreen,
                                    fontSize = 11.sp,
                                    modifier = Modifier.padding(
                                        horizontal = 10.dp,
                                        vertical = 6.dp
                                    )
                                )
                            }
                        }

                        HorizontalDivider(
                            color = AgentBackground
                        )

                        Text(
                            agent.description,
                            fontSize = 12.sp,
                            color = AgentMuted,
                            lineHeight = 18.sp
                        )
                    }
                }
            }
        }
    }
}
