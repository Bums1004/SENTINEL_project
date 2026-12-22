package com.sentinel.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sentinel.app.ui.theme.SENTINELTheme
import com.sentinel.app.ui.theme.screens.ProjectsScreen
import com.sentinel.app.ui.theme.screens.FindingsScreen
import com.sentinel.app.ui.theme.screens.ReportsScreen
import com.sentinel.app.data.RetrofitClient
import com.sentinel.app.data.ProjectResponse
import com.sentinel.app.ui.theme.screens.ProjectDetailScreen
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch

private val Navy = Color(0xFF142D4E)
private val Blue = Color(0xFF3478D4)
private val Background = Color(0xFFF5F7FA)
private val Muted = Color(0xFF718096)
private val Green = Color(0xFF16A36A)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            SENTINELTheme {
                SentinelApp()
            }
        }
    }
}


@Composable
fun SentinelApp() {
    var selectedTab by remember { mutableIntStateOf(0) }
    var selectedProject by remember {
        mutableStateOf<ProjectResponse?>(null)
    }

    val isProjectDetail = selectedProject != null

    Scaffold(
        containerColor = Background,
        bottomBar = {
            if (!isProjectDetail) {
                NavigationBar(
                    containerColor = Color.White
                ) {
                    val tabs = listOf(
                        "Home", "Projects", "Findings", "Reports"
                    )
                    val icons = listOf(
                        Icons.Default.Home,
                        Icons.Default.Folder,
                        Icons.Default.Shield,
                        Icons.Default.Description
                    )

                    tabs.forEachIndexed { index, title ->
                        NavigationBarItem(
                            selected = selectedTab == index,
                            onClick = { selectedTab = index },
                            icon = {
                                Icon(
                                    icons[index],
                                    contentDescription = title
                                )
                            },
                            label = {
                                Text(title, fontSize = 10.sp)
                            },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Blue,
                                selectedTextColor = Blue,
                                indicatorColor = Color(0xFFE8F0FC)
                            )
                        )
                    }
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    if (isProjectDetail) PaddingValues(0.dp)
                    else padding
                )
        ) {
            val project = selectedProject

            if (project != null) {
                ProjectDetailScreen(
                    project = project,
                    onBack = {
                        selectedProject = null
                    }
                )
            } else {
                when (selectedTab) {
                    0 -> HomeScreen()

                    1 -> ProjectsScreen(
                        onProjectClick = { clickedProject ->
                            selectedProject = clickedProject
                        }
                    )

                    2 -> FindingsScreen()
                    3 -> ReportsScreen()

                    else -> PlaceholderScreen(
                        title = listOf(
                            "Home", "Projects", "Findings", "Reports"
                        )[selectedTab]
                    )
                }
            }
        }
    }
}



@Composable
fun HomeScreen() {
    var serverStatus by remember { mutableStateOf("Not Connected") }
    var isLoading by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    "SENTINEL",
                    fontSize = 25.sp,
                    fontWeight = FontWeight.Bold,
                    color = Navy
                )
                Text(
                    "WEB SECURITY ASSESSMENT",
                    fontSize = 10.sp,
                    color = Muted,
                    letterSpacing = 1.5.sp
                )
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = Color.White
            ) {
                Icon(
                    Icons.Default.NotificationsNone,
                    contentDescription = "Notifications",
                    modifier = Modifier.padding(12.dp),
                    tint = Navy
                )
            }
        }

        // Welcome
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(
                "Security Overview",
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
                color = Navy
            )
            Text(
                "Monitor your security assessments.",
                color = Muted,
                fontSize = 13.sp
            )
        }

        // Overview Card
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(
                containerColor = Navy
            )
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    "SYSTEM STATUS",
                    color = Color.LightGray,
                    fontSize = 11.sp,
                    letterSpacing = 1.5.sp
                )

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = Color(0xFF245C52)
                    ) {
                        Row(
                            modifier = Modifier.padding(
                                horizontal = 10.dp,
                                vertical = 6.dp
                            ),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                Icons.Default.CheckCircle,
                                contentDescription = null,
                                tint = Color(0xFF75E0B3),
                                modifier = Modifier.size(15.dp)
                            )
                            Text(
                                "Ready",
                                color = Color(0xFF75E0B3),
                                fontSize = 12.sp
                            )
                        }
                    }
                }

                Text(
                    "Scan. Analyze. Report.",
                    color = Color.White,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.SemiBold
                )

                Text(
                    "Web application security assessment platform",
                    color = Color.LightGray,
                    fontSize = 12.sp
                )
            }
        }

        // Statistics
        Text(
            "Assessment Overview",
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            color = Navy
        )

        Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard("Projects", "01", Icons.Default.Folder, Modifier.weight(1f))
            StatCard("Findings", "00", Icons.Default.Shield, Modifier.weight(1f))
        }

        Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            StatCard("Reports", "00", Icons.Default.Description, Modifier.weight(1f))
        }

        Text(
            "Recent Activity",
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            color = Navy
        )

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = Color.White
            )
        ) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    Icons.Default.Info,
                    contentDescription = null,
                    tint = Blue
                )
                Column {
                    Text(
                        "SENTINEL initialized",
                        fontWeight = FontWeight.SemiBold,
                        color = Navy
                    )
                    Text(
                        "Application interface is ready.",
                        fontSize = 12.sp,
                        color = Muted
                    )
                }
            }
        }

        // Backend Connection Test
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = Color.White
            )
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    "Backend Connection",
                    fontWeight = FontWeight.Bold,
                    color = Navy
                )

                Text(
                    "Server Status: $serverStatus",
                    color = Muted
                )

                Button(
                    onClick = {
                        scope.launch {
                            isLoading = true
                            serverStatus = "Connecting..."

                            try {
                                val response =
                                    RetrofitClient.api.checkHealth()

                                serverStatus = response.status
                            } catch (e: Exception) {
                                e.printStackTrace()
                                serverStatus = "Connection Failed: ${e.message}"
                            }

                            isLoading = false
                        }
                    },
                    enabled = !isLoading
                ) {
                    if (isLoading) {
                        CircularProgressIndicator()
                    } else {
                        Text("Test Backend Connection")
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
    }
}

@Composable
fun StatCard(
    title: String,
    value: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    modifier: Modifier = Modifier
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = Color.White
        )
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(icon, contentDescription = null, tint = Blue)
            Text(
                value,
                fontSize = 25.sp,
                fontWeight = FontWeight.Bold,
                color = Navy
            )
            Text(title, fontSize = 12.sp, color = Muted)
        }
    }
}

@Composable
fun PlaceholderScreen(title: String) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Background),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                title,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold,
                color = Navy
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                "Coming Soon",
                color = Muted
            )
        }
    }
}
