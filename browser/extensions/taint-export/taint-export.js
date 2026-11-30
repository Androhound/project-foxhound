(function() {
  'use strict';

  // Prevent multiple initializations if script runs multiple times
  if (window.__taintExportInitialized) {
    return;
  }
  window.__taintExportInitialized = true;

  // Cache the export URL and single-mode flag to avoid repeated API calls
  let cachedExportUrl = null;
  let cachedSingleMode = false;
  let initPromise = null;

  // Track in-flight requests to serialize network calls
  let fetchInProgress = false;
  let pendingReports = [];

  // Reports that arrive before the export URL is known. Asking for the URL
  // takes a round trip to the parent process; flows that reach a sink in the
  // meantime (inline scripts, early analytics) must not be lost.
  let earlyReports = [];
  const MAX_EARLY_REPORTS = 10000;

  // Position of a report among all reports of this document, so that a
  // receiver can tell whether the first or the last ones are missing.
  let reportSeq = 0;

  // Whether the receiver wants to be told when a page starts loading. It asks
  // for that with "pagestart=1" in the query of the export URL; a receiver
  // that does not ask never gets such a message.
  let pageStartWanted = false;

  function pageStartRequested(urlString) {
    try {
      return new URL(urlString).searchParams.get("pagestart") === "1";
    } catch (e) {
      return false;
    }
  }

  // Validate that a string is a valid URL
  function isValidUrl(urlString) {
    if (!urlString || urlString === "") {
      return false;
    }
    try {
      const url = new URL(urlString);
      // Only allow http and https protocols for security
      return url.protocol === "http:" || url.protocol === "https:";
    } catch (e) {
      return false;
    }
  }

  // Initialize the export URL and single-mode flag (called once at startup)
  function initializeConfig() {
    if (!initPromise) {
      initPromise = Promise.all([
        browser.tainting.getTaintExportUrl(),
        browser.tainting.getTaintExportSingleMode()
      ])
        .then(([url, singleMode]) => {
          // Validate the URL
          if (!url || url === "") {
            cachedExportUrl = "";
            console.info("[Taint-Export] No export URL configured");
            return { url: "", singleMode: false };
          }

          if (!isValidUrl(url)) {
            console.error("[Taint-Export] Invalid URL provided:", url);
            cachedExportUrl = "";
            cachedSingleMode = false;
            return { url: "", singleMode: false };
          }

          cachedExportUrl = url;
          cachedSingleMode = singleMode;
          pageStartWanted = pageStartRequested(url);
          console.info("[Taint-Export] Initialized with valid URL, single-mode:", singleMode);
          return { url: cachedExportUrl, singleMode: cachedSingleMode };
        })
        .catch((e) => {
          console.error("[Taint-Export] Failed to initialize configuration:", e);
          cachedExportUrl = "";
          cachedSingleMode = false;
          return { url: "", singleMode: false };
        });
    }
    return initPromise;
  }

  // Send a batch of taint reports to the server
  async function sendReports(reports) {
    if (fetchInProgress) {
      // Queue reports if a fetch is already in progress
      pendingReports.push(...reports);
      return;
    }

    fetchInProgress = true;

    try {
      let body_string;

      // Check if single-mode is enabled (legacy format)
      if (cachedSingleMode && reports.length > 0) {
        // Send only the first report in legacy format
        body_string = JSON.stringify(reports[0]);

        // Queue remaining reports for next iteration
        if (reports.length > 1) {
          pendingReports.push(...reports.slice(1));
        }

        console.debug("[Taint-Export] Sending single taint flow (legacy mode) to " + cachedExportUrl);
      } else {
        // Send all reports in batch format
        body_string = JSON.stringify({
          findings: reports
        });

        console.debug("[Taint-Export] Sending " + reports.length + " taint flow(s) to " + cachedExportUrl);
      }

      // fetch is a sink, so untaint to prevent recursive events
      body_string.untaint();

      const response = await fetch(cachedExportUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: body_string
      });

      // Only print something if there is an error response code
      if (response.status < 200 || response.status >= 300) {
        console.error("[Taint-Export] Response:", response.status, "from:", cachedExportUrl);
      }
    } catch (e) {
      console.error("[Taint-Export] Error exporting taint flows:", e);
    } finally {
      fetchInProgress = false;

      // Process any reports that queued up during the fetch
      if (pendingReports.length > 0) {
        const nextBatch = pendingReports.splice(0);
        sendReports(nextBatch);
      }
    }
  }

  // Tell the receiver that this page exists and how long ago it started to
  // load. A crawler can then give every page the same time, counted from the
  // start of the page instead of from the launch of the browser.
  async function sendPageStart() {
    try {
      const message = JSON.stringify({
        pageStart: {
          loc: stringifyValue(window.location.href),
          timestamp: Date.now(),
          // Milliseconds since this document started loading, taken as late
          // as possible: the receiver subtracts it from the time of arrival.
          pageTime: Math.round(performance.now()),
        },
      });

      // The address of the page is a taint source and fetch is a sink
      message.untaint();

      const response = await fetch(cachedExportUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: message
      });

      if (response.status < 200 || response.status >= 300) {
        console.error("[Taint-Export] Response:", response.status, "to page start from:", cachedExportUrl);
      }
    } catch (e) {
      console.error("[Taint-Export] Error announcing the page start:", e);
    }
  }

  function cloneJsonSafe(value, fallback) {
    try {
      return JSON.parse(JSON.stringify(value));
    } catch (e) {
      console.warn("[Taint-Export] Could not clone taint metadata:", e);
      return fallback;
    }
  }

  function stringifyValue(value) {
    if (value === undefined || value === null) {
      return "";
    }

    try {
      return String(value);
    } catch (e) {
      return "";
    }
  }

  function normalizeTaintReport(report) {
    const detail = report && report.detail ? report.detail : {};
    const str = detail.str;
    const timestamp =
      typeof detail.timestamp === "number" ? detail.timestamp : Date.now();

    return {
      detail: {
        subframe: Boolean(detail.subframe),
        loc: stringifyValue(detail.loc),
        parentloc: stringifyValue(detail.parentloc),
        referrer: stringifyValue(detail.referrer),
        str: stringifyValue(str),
        sink: stringifyValue(detail.sink),
        stack: stringifyValue(detail.stack),
        timestamp,
      },
      taint: cloneJsonSafe(str && str.taint ? str.taint : [], []),
      timestamp: Date.now(),
      // Counter within this document, starting at 0.
      seq: reportSeq++,
      // Milliseconds since this document started loading. Lets an analysis
      // compare targets over the same span of page lifetime.
      pageTime: Math.round(performance.now()),
    };
  }

  // Event handler for Tainfox taint report
  function handleTaintReport(report) {
    // Skip if not configured
    if (cachedExportUrl === "") {
      return;
    }

    try {
      // Capture the report now, even if it cannot be sent yet.
      const reportData = normalizeTaintReport(report);

      // Still initializing: keep the report until the export URL is known
      if (cachedExportUrl === null) {
        if (earlyReports.length < MAX_EARLY_REPORTS) {
          earlyReports.push(reportData);
        }
        return;
      }

      // Send immediately (no batching by default)
      sendReports([reportData]);
    } catch (e) {
      console.error("[Taint-Export] Error handling taint report:", e);
    }
  }

  // Start listening right away, before the configuration is available
  console.info("[Taint-Export] Starting Taint Export Service");
  window.addEventListener('__taintreport', handleTaintReport);

  initializeConfig().then(() => {
    // Only the page itself announces its start, not the frames inside it
    if (cachedExportUrl !== "" && pageStartWanted && window.top === window.self) {
      sendPageStart();
    }

    const buffered = earlyReports;
    earlyReports = [];
    if (cachedExportUrl !== "" && buffered.length > 0) {
      console.debug("[Taint-Export] Sending " + buffered.length + " early taint flow(s)");
      sendReports(buffered);
    }
    console.info("[Taint-Export] Ready to export taint flows");
  });

})(window);
