package com.sentinel.app.data

import com.google.gson.Gson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StoredScanAlertsTest {
    @Test
    fun `reads existing alert fields without changing discovery fields`() {
        val results = Gson().fromJson(
            """{
                "total_urls":1,"discovered_urls":["http://127.0.0.1:3002/#/about"],
                "zap_alerts":[{"alert":"Example review note","risk":"Low","url":"http://127.0.0.1:3002/",
                    "description":"Manually seeded display test","evidence":"Example marker"}]
            }""".trimIndent(),
            ScanResultsResponse::class.java
        )
        assertEquals(listOf("http://127.0.0.1:3002/#/about"), results.discoveredUrls)
        val alert = results.zapAlerts.orEmpty().single()
        assertEquals("Example review note", alert.alert)
        assertEquals("Low", alert.risk)
        assertEquals("http://127.0.0.1:3002/", alert.url)
        assertEquals("Manually seeded display test", alert.description)
        assertEquals("Example marker", alert.evidence)
    }

    @Test
    fun `results without stored alerts still decode`() {
        for (json in listOf(
            """{"total_urls":0,"discovered_urls":[]}""",
            """{"total_urls":0,"discovered_urls":[],"zap_alerts":null}"""
        )) {
            val results = Gson().fromJson(json, ScanResultsResponse::class.java)
            assertTrue(results.zapAlerts.orEmpty().isEmpty())
        }
    }
}
