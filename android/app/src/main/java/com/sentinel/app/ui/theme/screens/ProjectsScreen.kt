package com.sentinel.app.ui.theme.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.clickable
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
import com.sentinel.app.data.ProjectResponse
import com.sentinel.app.data.ProjectCreateRequest
import com.sentinel.app.data.RetrofitClient
import kotlinx.coroutines.launch

private val Navy = Color(0xFF142D4E)
private val Blue = Color(0xFF3478D4)
private val Background = Color(0xFFF5F7FA)
private val Muted = Color(0xFF718096)

@Composable
fun ProjectsScreen(
    onProjectClick: (ProjectResponse) -> Unit
) {
    var projects by remember {
        mutableStateOf<List<ProjectResponse>>(emptyList())
    }

    var showDialog by remember { mutableStateOf(false) }
    var projectToDelete by remember { mutableStateOf<ProjectResponse?>(null) }
    var deleteErrorMessage by remember { mutableStateOf<String?>(null) }
    var isDeleting by remember { mutableStateOf(false) }
    var projectName by remember { mutableStateOf("") }
    var projectTarget by remember { mutableStateOf("") }

    var isLoading by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var createErrorMessage by remember { mutableStateOf<String?>(null) }

    val scope = rememberCoroutineScope()

    suspend fun loadProjects() {
        errorMessage = null

        try {
            projects = RetrofitClient.api.getProjects().projects
        } catch (e: Exception) {
            errorMessage = "Failed to load projects: ${e.message}"
        }
    }

    LaunchedEffect(Unit) {
        isLoading = true
        loadProjects()
        isLoading = false
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Background)
            .padding(20.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    "Projects",
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                    color = Navy
                )

                Text(
                    "Manage your security assessments",
                    color = Muted,
                    fontSize = 13.sp
                )
            }

            FilledIconButton(
                onClick = {
                    createErrorMessage = null
                    showDialog = true
                },
                enabled = !isLoading,
                colors = IconButtonDefaults.filledIconButtonColors(
                    containerColor = Blue
                )
            ) {
                Icon(
                    Icons.Default.Add,
                    contentDescription = "Add Project",
                    tint = Color.White
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        // Total Projects
        Card(
            modifier = Modifier
                .fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = Navy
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
                        "TOTAL PROJECTS",
                        color = Color.LightGray,
                        fontSize = 11.sp
                    )

                    Spacer(Modifier.height(8.dp))

                    Text(
                        "${projects.size}",
                        color = Color.White,
                        fontSize = 30.sp,
                        fontWeight = FontWeight.Bold
                    )
                }

                Icon(
                    Icons.Default.Folder,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(38.dp)
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        // Project List Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "Your Projects",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = Navy
            )

            IconButton(
                onClick = {
                    scope.launch {
                        isLoading = true
                        loadProjects()
                        isLoading = false
                    }
                },
                enabled = !isLoading
            ) {
                Icon(
                    Icons.Default.Refresh,
                    contentDescription = "Refresh",
                    tint = Blue
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        if (isLoading) {
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = Blue
            )

            Spacer(Modifier.height(12.dp))
        }

        // Loading Error
        errorMessage?.let { error ->
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = Color(0xFFFFEEEE)
                )
            ) {
                Column(
                    modifier = Modifier.padding(16.dp)
                ) {
                    Text(
                        error,
                        color = Color.Red,
                        fontSize = 12.sp
                    )

                    TextButton(
                        onClick = {
                            scope.launch {
                                isLoading = true
                                loadProjects()
                                isLoading = false
                            }
                        },
                        enabled = !isLoading
                    ) {
                        Text("Retry")
                    }
                }
            }

            Spacer(Modifier.height(12.dp))
        }

        // Project List
        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (projects.isEmpty() && !isLoading && errorMessage == null) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = Color.White
                        )
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(28.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Icon(
                                Icons.Default.FolderOpen,
                                contentDescription = null,
                                tint = Muted,
                                modifier = Modifier.size(42.dp)
                            )

                            Spacer(Modifier.height(12.dp))

                            Text(
                                "No Projects Yet",
                                color = Navy,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp
                            )

                            Spacer(Modifier.height(6.dp))

                            Text(
                                "Create your first project to get started.",
                                color = Muted,
                                fontSize = 12.sp
                            )
                        }
                    }
                }
            }

            items(
                items = projects,
                key = { project: ProjectResponse -> project.id }
            ) { project: ProjectResponse ->

                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            onProjectClick(project)
                        },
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
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.Default.Shield,
                                contentDescription = null,
                                tint = Blue
                            )

                            Spacer(Modifier.width(10.dp))

                            Text(
                                project.name,
                                color = Navy,
                                fontWeight = FontWeight.Bold,
                                fontSize = 16.sp,
                                modifier = Modifier.weight(1f)
                            )

                            IconButton(
                                onClick = {
                                    deleteErrorMessage = null
                                    projectToDelete = project
                                },
                                enabled = !isLoading && !isDeleting
                            ) {
                                Icon(
                                    Icons.Default.DeleteOutline,
                                    contentDescription = "Delete Project",
                                    tint = Color(0xFFD64545)
                                )
                            }
                        }

                        Text(
                            project.targetUrl,
                            color = Muted,
                            fontSize = 12.sp
                        )

                        HorizontalDivider(color = Background)

                        Surface(
                            color = Color(0xFFEAF6EF),
                            shape = RoundedCornerShape(8.dp)
                        ) {
                            Text(
                                project.status,
                                color = Color(0xFF168653),
                                fontSize = 11.sp,
                                modifier = Modifier.padding(
                                    horizontal = 10.dp,
                                    vertical = 6.dp
                                )
                            )
                        }
                    }
                }
            }
        }
    }


    // Delete Project Confirmation Dialog
    projectToDelete?.let { project ->
        AlertDialog(
            onDismissRequest = {
                if (!isDeleting) {
                    projectToDelete = null
                    deleteErrorMessage = null
                }
            },
            title = {
                Text(
                    "Delete Project?",
                    color = Navy
                )
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Are you sure you want to delete \"${project.name}\"?",
                        color = Navy
                    )

                    Text(
                        "All assessments, scan results, findings, and reports associated with this project will also be deleted. This action cannot be undone.",
                        color = Muted,
                        fontSize = 13.sp
                    )

                    deleteErrorMessage?.let { message ->
                        Text(
                            message,
                            color = Color.Red,
                            fontSize = 12.sp
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !isDeleting,
                    onClick = {
                        scope.launch {
                            isDeleting = true
                            deleteErrorMessage = null

                            try {
                                RetrofitClient.api.deleteProject(project.id)
                                projectToDelete = null
                                loadProjects()
                            } catch (e: Exception) {
                                deleteErrorMessage =
                                    "Failed to delete project: ${e.message}"
                            } finally {
                                isDeleting = false
                            }
                        }
                    }
                ) {
                    if (isDeleting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Text(
                            "Delete",
                            color = Color(0xFFD64545)
                        )
                    }
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        if (!isDeleting) {
                            projectToDelete = null
                            deleteErrorMessage = null
                        }
                    },
                    enabled = !isDeleting
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    // Create Project Dialog
    if (showDialog) {
        AlertDialog(
            onDismissRequest = {
                if (!isLoading) {
                    showDialog = false
                }
            },

            title = {
                Text(
                    "New Project",
                    color = Navy
                )
            },

            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    OutlinedTextField(
                        value = projectName,
                        onValueChange = {
                            projectName = it
                            createErrorMessage = null
                        },
                        label = {
                            Text("Project Name")
                        },
                        singleLine = true,
                        enabled = !isLoading
                    )

                    OutlinedTextField(
                        value = projectTarget,
                        onValueChange = {
                            projectTarget = it
                            createErrorMessage = null
                        },
                        label = {
                            Text("Target URL")
                        },
                        singleLine = true,
                        enabled = !isLoading
                    )

                    createErrorMessage?.let {
                        Text(
                            it,
                            color = Color.Red,
                            fontSize = 12.sp
                        )
                    }
                }
            },

            confirmButton = {
                TextButton(
                    enabled = !isLoading &&
                            projectName.isNotBlank() &&
                            projectTarget.isNotBlank(),

                    onClick = {
                        scope.launch {
                            isLoading = true
                            createErrorMessage = null

                            try {
                                RetrofitClient.api.createProject(
                                    ProjectCreateRequest(
                                        name = projectName.trim(),
                                        targetUrl = projectTarget.trim()
                                    )
                                )

                                projectName = ""
                                projectTarget = ""
                                showDialog = false

                                // Refresh without launching another coroutine
                                loadProjects()

                            } catch (e: Exception) {
                                createErrorMessage =
                                    "Failed to create project: ${e.message}"
                            } finally {
                                isLoading = false
                            }
                        }
                    }
                ) {
                    if (isLoading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Text("Create")
                    }
                }
            },

            dismissButton = {
                TextButton(
                    onClick = {
                        if (!isLoading) {
                            showDialog = false
                        }
                    },
                    enabled = !isLoading
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}
