
package com.sentinel.app.ui.theme.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import com.sentinel.app.data.RetrofitClient
import com.sentinel.app.data.ReportDetailResponse
import kotlinx.coroutines.launch
import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.compose.foundation.Image
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.Job
import java.io.File

private val ReportNavy = Color(0xFF142D4E)
private val ReportBlue = Color(0xFF3478D4)
private val ReportBackground = Color(0xFFF5F7FA)
private val ReportMuted = Color(0xFF718096)

private data class ReportUi(
    val id: String,
    val title: String,
    val projectName: String,
    val target: String,
    val date: String
)


@Composable
fun ReportsScreen() {
    val api = remember { RetrofitClient.api }
    val scope = rememberCoroutineScope()
    val context = androidx.compose.ui.platform.LocalContext.current

    var reports by remember { mutableStateOf<List<ReportUi>>(emptyList()) }
    var selectedReport by remember { mutableStateOf<ReportDetailResponse?>(null) }

    var selectedPdfFile by remember { mutableStateOf<File?>(null) }
    var isPdfLoading by remember { mutableStateOf(false) }

    var isLoading by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var infoMessage by remember { mutableStateOf<String?>(null) }

    var reportToDelete by remember {
        mutableStateOf<ReportUi?>(null)
    }

    var deletingItemId by remember {
        mutableStateOf<String?>(null)
    }

    var deleteErrorMessage by remember {
        mutableStateOf<String?>(null)
    }

    suspend fun loadData() {
        isLoading = true
        errorMessage = null
        infoMessage = null

        try {
            val projectResponse = api.getProjects()
            val loadedReports = mutableListOf<ReportUi>()

            // Reports 화면은 저장된 보고서만 조회합니다.
            // 삭제된 보고서를 화면 진입/새로고침 시 다시 생성하지 않습니다.
            for (project in projectResponse.projects) {
                val assessmentResponse = api.getAssessments(project.id)

                for (assessment in assessmentResponse.assessments) {
                    val reportResponse = api.getReports(assessment.id)

                    reportResponse.reports.forEach { report ->
                        loadedReports.add(
                            ReportUi(
                                id = report.id,
                                title = report.title,
                                projectName = project.name,
                                target = project.targetUrl,
                                date = report.createdAt?.take(10) ?: "Date unavailable"
                            )
                        )
                    }
                }
            }

            reports = loadedReports

        } catch (e: Exception) {
            errorMessage = e.message ?: "Failed to load reports."
        } finally {
            isLoading = false
        }
    }

    LaunchedEffect(Unit) {
        loadData()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(ReportBackground)
            .padding(20.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    "Reports",
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold,
                    color = ReportNavy
                )

                Spacer(Modifier.height(5.dp))

                Text(
                    "Security assessment reports",
                    fontSize = 13.sp,
                    color = ReportMuted
                )
            }

            IconButton(
                onClick = {
                    scope.launch { loadData() }
                },
                enabled = !isLoading
            ) {
                Icon(
                    Icons.Default.Refresh,
                    contentDescription = "Refresh",
                    tint = ReportBlue
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = ReportNavy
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
                        "TOTAL REPORTS",
                        fontSize = 11.sp,
                        color = Color.LightGray
                    )

                    Spacer(Modifier.height(8.dp))

                    Text(
                        reports.size.toString().padStart(2, '0'),
                        fontSize = 30.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )

                    Text(
                        "Generated reports",
                        fontSize = 12.sp,
                        color = Color.LightGray
                    )
                }

                Icon(
                    Icons.Default.Description,
                    contentDescription = null,
                    tint = Color.White,
                    modifier = Modifier.size(42.dp)
                )
            }
        }

        Spacer(Modifier.height(20.dp))

        if (isLoading) {
            LinearProgressIndicator(
                modifier = Modifier.fillMaxWidth(),
                color = ReportBlue
            )
            Spacer(Modifier.height(12.dp))
        }

        errorMessage?.let {
            Text(
                text = it,
                color = MaterialTheme.colorScheme.error,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(8.dp))
        }

        infoMessage?.let {
            Text(
                text = it,
                color = ReportBlue,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(8.dp))
        }

        Text(
            "Assessment Reports (${reports.size})",
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            color = ReportNavy
        )

        Spacer(Modifier.height(12.dp))

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(bottom = 16.dp)
        ) {
            items(reports, key = { it.id }) { report ->
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = Color.White
                    ),
                    onClick = {
                        scope.launch {
                            try {
                                selectedReport = api.getReport(report.id)
                            } catch (e: Exception) {
                                errorMessage =
                                    e.message ?: "Failed to load report details."
                            }
                        }
                    }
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
                                    Icons.Default.Description,
                                    contentDescription = null,
                                    tint = ReportBlue,
                                    modifier = Modifier
                                        .padding(12.dp)
                                        .size(24.dp)
                                )
                            }

                            Column(
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    report.title,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 14.sp,
                                    color = ReportNavy
                                )

                                Text(
                                    report.projectName,
                                    fontSize = 11.sp,
                                    color = ReportMuted
                                )
                            }

                            IconButton(
                                onClick = {
                                    deleteErrorMessage = null
                                    reportToDelete = report
                                },
                                enabled = deletingItemId == null
                            ) {
                                Icon(
                                    Icons.Default.Delete,
                                    contentDescription = "Delete Report",
                                    tint = Color(0xFFD64545)
                                )
                            }
                        }

                        HorizontalDivider(color = ReportBackground)

                        Text(
                            "TARGET",
                            fontSize = 10.sp,
                            color = ReportMuted
                        )

                        Text(
                            report.target,
                            fontSize = 12.sp,
                            color = ReportNavy
                        )

                        Text(
                            report.date,
                            fontSize = 11.sp,
                            color = ReportMuted
                        )
                    }
                }
            }

            if (reports.isEmpty() && !isLoading) {
                item {
                    Text(
                        "No reports have been generated yet.",
                        color = ReportMuted,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(vertical = 16.dp)
                    )
                }
            }


        }
    }

    selectedReport?.let { report ->
        AlertDialog(
            onDismissRequest = {
                selectedReport = null
            },
            title = {
                Text(
                    "Report Details",
                    color = ReportNavy
                )
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        report.title,
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        "Assessment ID: ${report.assessmentId}",
                        fontSize = 11.sp,
                        color = ReportMuted
                    )

                    Text(
                        "Generation status: ${report.status}",
                        fontSize = 12.sp,
                        color = if (report.status.equals("processing", ignoreCase = true)) ReportBlue else ReportMuted
                    )
                    if (report.status.equals("processing", ignoreCase = true)) {
                        Text(
                            "AI remediation analysis is still running. Please refresh and try again later.",
                            fontSize = 12.sp,
                            color = ReportMuted
                        )
                    }

                    HorizontalDivider()

                    Text(
                        report.content,
                        fontSize = 12.sp,
                        color = ReportNavy
                    )
                }
            },
            confirmButton = {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    TextButton(
                        onClick = {
                            selectedReport = null
                        }
                    ) {
                        Text("Close")
                    }

                    Button(
                        enabled = !isPdfLoading && !report.status.equals("processing", ignoreCase = true),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ReportBlue
                        ),
                        onClick = {
                            scope.launch {
                                isPdfLoading = true
                                errorMessage = null

                                try {
                                    val body = api.getReportPdf(report.id)

                                    val pdfFile = withContext(Dispatchers.IO) {
                                        val file = File(
                                            context.cacheDir,
                                            "report_${report.id}.pdf"
                                        )

                                        body.byteStream().use { input ->
                                            file.outputStream().use { output ->
                                                input.copyTo(output)
                                            }
                                        }

                                        // PDF 응답이 실제 PDF 파일인지 확인합니다.
                                        val signature = ByteArray(5)
                                        file.inputStream().use { input ->
                                            val read = input.read(signature)
                                            if (read != 5 ||
                                                String(signature, Charsets.US_ASCII) != "%PDF-"
                                            ) {
                                                throw IllegalStateException(
                                                    "The server response is not a valid PDF file."
                                                )
                                            }
                                        }

                                        if (file.length() == 0L) {
                                            throw IllegalStateException("The PDF file is empty.")
                                        }

                                        file
                                    }

                                    // 상세 AlertDialog를 닫은 뒤 PDF Dialog를 표시합니다.
                                    // 두 Dialog가 동시에 떠서 뷰어가 가려지는 문제를 방지합니다.
                                    selectedReport = null
                                    selectedPdfFile = pdfFile

                                } catch (e: Exception) {
                                    errorMessage =
                                        e.message ?: "PDF loading failed."
                                } finally {
                                    isPdfLoading = false
                                }
                            }
                        }
                    ) {
                        if (isPdfLoading) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                color = Color.White,
                                strokeWidth = 2.dp
                            )
                        } else {
                            Icon(
                                Icons.Default.PictureAsPdf,
                                contentDescription = null
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("View PDF")
                        }
                    }
                }
            }
        )
    }

    selectedPdfFile?.let { file ->
        PdfViewerDialog(
            file = file,
            onDismiss = {
                selectedPdfFile = null
            }
        )
    }

    reportToDelete?.let { report ->
        AlertDialog(
            onDismissRequest = {
                if (deletingItemId == null) {
                    reportToDelete = null
                }
            },
            title = {
                Text("Delete Report?")
            },
            text = {
                Column(
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Are you sure you want to delete \"${report.title}\"?"
                    )

                    deleteErrorMessage?.let {
                        Text(
                            text = it,
                            color = MaterialTheme.colorScheme.error,
                            fontSize = 12.sp
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = deletingItemId == null,
                    onClick = {
                        scope.launch {
                            deletingItemId = report.id
                            errorMessage = null
                            infoMessage = null

                            try {
                                api.deleteReport(report.id)
                                reportToDelete = null
                                selectedReport = null
                                loadData()
                                infoMessage = "Report deleted successfully."
                            } catch (e: Exception) {
                                deleteErrorMessage =
                                    e.message ?: "Report deletion failed."
                            } finally {
                                deletingItemId = null
                            }
                        }
                    }
                ) {
                    Text("Delete", color = Color.Red)
                }
            },
            dismissButton = {
                TextButton(
                    enabled = deletingItemId == null,
                    onClick = {
                        reportToDelete = null
                    }
                ) {
                    Text("Cancel")
                }
            }
        )
    }


}



@Composable
private fun PdfViewerDialog(
    file: File,
    onDismiss: () -> Unit
) {
    val descriptor = remember(file) {
        ParcelFileDescriptor.open(
            file,
            ParcelFileDescriptor.MODE_READ_ONLY
        )
    }

    val renderer = remember(file) {
        PdfRenderer(descriptor)
    }

    var zoomScale by remember {
        mutableFloatStateOf(1f)
    }

    DisposableEffect(renderer) {
        onDispose {
            renderer.close()
            descriptor.close()
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(ReportBackground)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ReportNavy)
                    .padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        "PDF Viewer",
                        color = Color.White,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        "${renderer.pageCount} Pages",
                        color = Color.LightGray,
                        fontSize = 12.sp
                    )
                }

                IconButton(onClick = onDismiss) {
                    Icon(
                        Icons.Default.Close,
                        contentDescription = "Close PDF",
                        tint = Color.White
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(ReportNavy)
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = {
                        zoomScale = (zoomScale - 0.25f).coerceAtLeast(1f)
                    }
                ) {
                    Text("−", color = Color.White)
                }

                Text(
                    "${(zoomScale * 100).toInt()}%",
                    color = Color.White
                )

                TextButton(
                    onClick = {
                        zoomScale = (zoomScale + 0.25f).coerceAtMost(3f)
                    }
                ) {
                    Text("+", color = Color.White)
                }

                TextButton(
                    onClick = {
                        zoomScale = 1f
                    }
                ) {
                    Text("맞춤", color = Color.White)
                }
            }

            val pdfListState = rememberLazyListState()
            val currentPage by remember {
                derivedStateOf { (pdfListState.firstVisibleItemIndex + 1).coerceAtMost(renderer.pageCount) }
            }

            Row(
                modifier = Modifier.fillMaxSize(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                LazyColumn(
                    state = pdfListState,
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    contentPadding = PaddingValues(12.dp)
                ) {
                    items(renderer.pageCount) { pageIndex ->
                        PdfPage(
                            renderer = renderer,
                            pageIndex = pageIndex,
                            zoomScale = zoomScale
                        )
                    }
                }

                Column(
                    modifier = Modifier
                        .width(30.dp)
                        .fillMaxHeight()
                        .padding(vertical = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        currentPage.toString(),
                        color = ReportNavy,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold
                    )
                    PdfVerticalScrollbar(
                        listState = pdfListState,
                        pageCount = renderer.pageCount,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        renderer.pageCount.toString(),
                        color = ReportMuted,
                        fontSize = 10.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun PdfPage(
    renderer: PdfRenderer,
    pageIndex: Int,
    zoomScale: Float
) {
    var bitmap by remember(renderer, pageIndex) {
        mutableStateOf<Bitmap?>(null)
    }

    var renderError by remember(renderer, pageIndex) {
        mutableStateOf(false)
    }

    DisposableEffect(renderer, pageIndex) {
        onDispose {
            bitmap?.let {
                if (!it.isRecycled) {
                    it.recycle()
                }
            }
        }
    }

    val configuration = androidx.compose.ui.platform.LocalConfiguration.current
    val density = androidx.compose.ui.platform.LocalDensity.current
    val screenWidthPx = with(density) { configuration.screenWidthDp.dp.roundToPx() }
    // 화면 표시 픽셀에 맞춰 렌더링합니다. 고정 1x 렌더링으로 인한 글자 흐림을 방지합니다.
    // 확대할 때만 해당 페이지를 더 높은 해상도로 다시 렌더링하며 메모리 상한을 둡니다.
    val targetWidthPx = (screenWidthPx * zoomScale).toInt().coerceIn(900, 3000)

    LaunchedEffect(renderer, pageIndex, targetWidthPx) {
        try {
            val rendered = withContext(Dispatchers.IO) {
                synchronized(renderer) {
                    val page = renderer.openPage(pageIndex)
                    try {
                        val scale = targetWidthPx.toFloat() / page.width.toFloat()
                        val maxDimension = 3000f
                        val boundedScale = minOf(
                            scale,
                            maxDimension / maxOf(page.width, page.height).toFloat()
                        )
                        val bitmapWidth = (page.width * boundedScale).toInt().coerceAtLeast(1)
                        val bitmapHeight = (page.height * boundedScale).toInt().coerceAtLeast(1)
                        val output = Bitmap.createBitmap(
                            bitmapWidth,
                            bitmapHeight,
                            Bitmap.Config.ARGB_8888
                        )
                        output.eraseColor(android.graphics.Color.WHITE)
                        page.render(
                            output,
                            null,
                            null,
                            PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY
                        )
                        output
                    } finally {
                        page.close()
                    }
                }
            }
            bitmap?.takeIf { it !== rendered && !it.isRecycled }?.recycle()
            bitmap = rendered
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            renderError = true
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(8.dp),
        colors = CardDefaults.cardColors(
            containerColor = Color.White
        ),
        elevation = CardDefaults.cardElevation(
            defaultElevation = 2.dp
        )
    ) {
        when {
            bitmap != null -> {
                val horizontalScrollState = rememberScrollState()

                BoxWithConstraints(
                    modifier = Modifier.fillMaxWidth()
                ) {
                    // 확대 시 이미지의 실제 레이아웃 폭도 함께 커지도록 합니다.
                    // graphicsLayer만 사용하는 시각적 확대와 달리 스크롤 영역에 반영됩니다.
                    val pageWidth = maxWidth * zoomScale

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(horizontalScrollState)
                    ) {
                        Image(
                            bitmap = bitmap!!.asImageBitmap(),
                            contentDescription = "PDF Page ${pageIndex + 1}",
                            modifier = Modifier.width(pageWidth),
                            contentScale = ContentScale.FillWidth
                        )
                    }
                }
            }

            renderError -> {
                Text(
                    "Failed to render page ${pageIndex + 1}",
                    color = Color.Red,
                    modifier = Modifier.padding(20.dp)
                )
            }

            else -> {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(300.dp),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator(
                        color = ReportBlue
                    )
                }
            }
        }
    }
}



@Composable
private fun PdfVerticalScrollbar(
    listState: LazyListState,
    pageCount: Int,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    var dragTop by remember { mutableFloatStateOf(0f) }
    var scrollJob by remember { mutableStateOf<Job?>(null) }

    DisposableEffect(Unit) {
        onDispose { scrollJob?.cancel() }
    }

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .pointerInput(listState, pageCount) {
                detectDragGestures(
                    onDragStart = { offset ->
                        dragTop = offset.y
                    },
                    onDrag = { change, dragAmount ->
                        change.consume()
                        dragTop = (dragTop + dragAmount.y).coerceIn(0f, size.height.toFloat())
                        val fraction = if (size.height <= 0f) 0f else dragTop / size.height
                        val targetPage = (fraction * (pageCount - 1).coerceAtLeast(0)).toInt()
                        // 드래그 이벤트마다 Coroutine을 누적하지 않고
                        // 직전 이동 요청을 취소해 마지막 위치만 반영합니다.
                        scrollJob?.cancel()
                        scrollJob = scope.launch {
                            listState.scrollToItem(targetPage)
                        }
                    }
                )
            }
    ) {
        val trackWidth = size.width * 0.28f
        val thumbHeight = (size.height / pageCount.coerceAtLeast(1)).coerceIn(36.dp.toPx(), size.height)
        val maxTop = (size.height - thumbHeight).coerceAtLeast(0f)
        val fraction = if (pageCount <= 1) 0f else {
            (listState.firstVisibleItemIndex.toFloat() / (pageCount - 1)).coerceIn(0f, 1f)
        }
        val thumbTop = maxTop * fraction
        drawRoundRect(
            color = ReportMuted.copy(alpha = 0.22f),
            topLeft = androidx.compose.ui.geometry.Offset((size.width - trackWidth) / 2f, 0f),
            size = androidx.compose.ui.geometry.Size(trackWidth, size.height),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(trackWidth, trackWidth)
        )
        drawRoundRect(
            color = ReportBlue,
            topLeft = androidx.compose.ui.geometry.Offset((size.width - trackWidth) / 2f, thumbTop),
            size = androidx.compose.ui.geometry.Size(trackWidth, thumbHeight),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(trackWidth, trackWidth)
        )
    }
}
