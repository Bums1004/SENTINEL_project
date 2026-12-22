package com.sentinel.app.data

import com.google.gson.annotations.SerializedName
import com.sentinel.app.BuildConfig
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Body
import retrofit2.http.Path
import retrofit2.http.Streaming
import retrofit2.http.DELETE
import okhttp3.ConnectionPool
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import okhttp3.ResponseBody
import java.util.concurrent.TimeUnit

data class HealthResponse(
    val status: String,
    val source: String? = null
)

data class ProjectCreateRequest(
    val name: String,
    @SerializedName("target_url")
    val targetUrl: String
)

data class ProjectResponse(
    val id: String,
    val name: String,
    @SerializedName("target_url")
    val targetUrl: String,
    val status: String
)

data class AssessmentResponse(
    val id: String,

    @SerializedName("project_id")
    val projectId: String,

    val status: String,

    @SerializedName("created_at")
    val createdAt: String? = null
)

data class AssessmentListResponse(
    val total: Int,
    val assessments: List<AssessmentResponse>
)

data class CreateAssessmentResponse(
    val message: String,
    val assessment: AssessmentResponse
)

data class ProjectListResponse(
    val total: Int,
    val projects: List<ProjectResponse>
)

data class CreateProjectResponse(
    val message: String,
    val project: ProjectResponse
)

data class ScanStartResponse(val scan: StartedScan)

data class ScanStatusResponse(
    @SerializedName("scan_id")
    val scanId: String,

    val status: String,
    val phase: String,
    val progress: Int,

    @SerializedName("active_scan_progress")
    val activeScanProgress: Int? = null,

    @SerializedName("total_urls")
    val totalUrls: Int = 0,

    @SerializedName("total_alerts")
    val totalAlerts: Int = 0,

    val error: String? = null
)

data class StartedScan(val id: String, val status: String)

data class LatestScanResponse(val scan: LatestScan? = null)

data class LatestScan(
    val id: String,
    val phase: String,
    @SerializedName("results_ready") val resultsReady: Boolean
)

data class ScanResultsResponse(
    @SerializedName("total_urls") val totalUrls: Int,
    @SerializedName("discovered_urls") val discoveredUrls: List<String>,
    @SerializedName("zap_alerts") val zapAlerts: List<StoredZapAlert>? = null
)

data class StoredZapAlert(
    val alert: String? = null,
    val name: String? = null,
    val risk: String? = null,
    val url: String? = null,
    val description: String? = null,
    val evidence: String? = null
)

data class ReportListResponse(
    val total: Int,
    val reports: List<ReportItem>
)

data class ReportItem(
    val id: String,
    @SerializedName("assessment_id")
    val assessmentId: String,
    val title: String,
    @SerializedName("created_at")
    val createdAt: String? = null
)

data class GenerateReportResponse(
    val message: String,
    @SerializedName("report_id")
    val reportId: String,
    @SerializedName("assessment_id")
    val assessmentId: String
)

data class ReportDetailResponse(
    val id: String,
    @SerializedName("assessment_id")
    val assessmentId: String,
    val title: String,
    val content: String,
    val status: String = "completed",
    @SerializedName("created_at")
    val createdAt: String? = null
)

data class ReportStatusResponse(
    @SerializedName("report_id") val reportId: String,
    val status: String,
    val error: String? = null,
    @SerializedName("completed_at") val completedAt: String? = null
)

data class DeleteProjectResponse(
    val message: String,

    @SerializedName("project_id")
    val projectId: String
)

data class DeleteResponse(
    val message: String
)

interface ApiService {

    @GET("health")
    suspend fun checkHealth(): HealthResponse

    @GET("projects")
    suspend fun getProjects(): ProjectListResponse

    @POST("projects")
    suspend fun createProject(
        @Body request: ProjectCreateRequest
    ): CreateProjectResponse

    @DELETE("projects/{project_id}")
    suspend fun deleteProject(
        @Path("project_id") projectId: String
    ): DeleteProjectResponse

    @GET("projects/{project_id}/assessments")
    suspend fun getAssessments(
        @Path("project_id") projectId: String
    ): AssessmentListResponse

    @POST("projects/{project_id}/assessments")
    suspend fun createAssessment(
        @Path("project_id") projectId: String
    ): CreateAssessmentResponse

    @POST("assessments/{assessment_id}/scan")
    suspend fun startAssessmentScan(@Path("assessment_id") assessmentId: String): ScanStartResponse

    @GET("assessments/{assessment_id}/scans/latest")
    suspend fun getLatestScan(@Path("assessment_id") assessmentId: String): LatestScanResponse

    @GET("scans/{scan_id}/status")
    suspend fun getScanStatus(
        @Path("scan_id") scanId: String
    ): ScanStatusResponse

    @GET("scans/{scan_id}/results")
    suspend fun getScanResults(@Path("scan_id") scanId: String): ScanResultsResponse

    @POST("scans/{scan_id}/ai-analysis")
    suspend fun runScanAiAnalysis(
        @Path("scan_id") scanId: String
    ): ResponseBody

    @POST("scans/{scan_id}/finalize-findings")
    suspend fun finalizeScanFindings(
        @Path("scan_id") scanId: String
    ): ResponseBody

    // Report APIs

    @GET("assessments/{assessment_id}/reports")
    suspend fun getReports(
        @Path("assessment_id") assessmentId: String
    ): ReportListResponse

    @POST("assessments/{assessment_id}/reports/generate")
    suspend fun generateReport(
        @Path("assessment_id") assessmentId: String
    ): GenerateReportResponse

    @GET("reports/{report_id}")
    suspend fun getReport(
        @Path("report_id") reportId: String
    ): ReportDetailResponse

    @GET("reports/{report_id}/status")
    suspend fun getReportStatus(
        @Path("report_id") reportId: String
    ): ReportStatusResponse

    @Streaming
    @GET("reports/{report_id}/pdf")
    suspend fun getReportPdf(
        @Path("report_id") reportId: String
    ): ResponseBody

    @DELETE("reports/{reportId}")
    suspend fun deleteReport(
        @Path("reportId") reportId: String
    ): DeleteResponse

    @DELETE("assessments/{assessmentId}")
    suspend fun deleteAssessment(
        @Path("assessmentId") assessmentId: String
    ): DeleteResponse
}



object RetrofitClient {

    private val logging = HttpLoggingInterceptor().apply {
        level = HttpLoggingInterceptor.Level.BODY
    }

    private val client = OkHttpClient.Builder()
        .addInterceptor(logging)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    // Do not retry non-idempotent POSTs or reuse an idle connection for them.
    private val writeClient = client.newBuilder()
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .retryOnConnectionFailure(false)
        .callTimeout(360, TimeUnit.SECONDS)
        .addInterceptor { chain ->
            val request = chain.request()
            if (request.url.encodedPath.endsWith("/scan") ||
                request.url.encodedPath.endsWith("/finalize-findings") ||
                request.url.encodedPath.endsWith("/ai-analysis") ||
                request.url.encodedPath.endsWith("/reports/generate")) {
                chain.withReadTimeout(330, TimeUnit.SECONDS).proceed(request)
            } else {
                chain.proceed(request)
            }
        }
        .build()

    private val pdfClient = client.newBuilder()
        .readTimeout(90, TimeUnit.SECONDS)
        .callTimeout(120, TimeUnit.SECONDS)
        .build()

    val api: ApiService by lazy {
        Retrofit.Builder()
            .baseUrl(BuildConfig.API_BASE_URL)
            .callFactory { request ->
                when {
                    request.url.encodedPath.endsWith("/pdf") ->
                        pdfClient.newCall(request)

                    request.method == "POST" ->
                        writeClient.newCall(request)

                    else ->
                        client.newCall(request)
                }
            }

            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ApiService::class.java)
    }
}