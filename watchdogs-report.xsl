<?xml version="1.0" encoding="UTF-8"?>
<!-- Renders watchdogs-report-*.xml as a dark dashboard in any browser. Keep this file next to the report. -->
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="html" encoding="UTF-8" indent="yes"/>
  <xsl:template match="/WatchDogsReport">
    <html lang="en">
      <head>
        <meta charset="utf-8"/>
        <title>WATCH DOGS Report</title>
        <style>
          :root{color-scheme:dark}
          body{margin:0;background:#0b0f19;color:#d7e0f5;font-family:Segoe UI,system-ui,sans-serif}
          header{padding:34px 28px;background:linear-gradient(120deg,#00ffc8,#ff2878);color:#06070d}
          header h1{margin:0;letter-spacing:6px}header p{margin:6px 0 0;font-weight:600}
          .wrap{max-width:1000px;margin:auto;padding:22px}
          .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
          .stat{background:#131a2b;border-radius:12px;padding:16px}.stat b{display:block;font-size:26px}.stat span{color:#8a97b8;font-size:13px}
          .card{background:#131a2b;border-left:5px solid;border-radius:10px;padding:14px 16px;margin-bottom:12px}
          .HOSTILE{border-color:#ff4d6d}.SUSPECT{border-color:#ffc247}
          .badge{font-size:12px;font-weight:700;padding:3px 9px;border-radius:99px;color:#06070d}
          .badge.HOSTILE{background:#ff4d6d}.badge.SUSPECT{background:#ffc247}
          .path{font-family:Consolas,monospace;word-break:break-all;margin:8px 0;color:#fff}
          ul{margin:0;padding-left:20px;color:#aab6d6;font-size:14px}
          .hash{font-family:Consolas,monospace;font-size:12px;color:#6b7799}
          .clean{padding:30px;text-align:center;color:#5eead4;font-size:20px}
          footer{text-align:center;color:#6b7799;padding:26px;font-size:13px}footer b{color:#ffd700}
        </style>
      </head>
      <body>
        <header><h1>WATCH DOGS</h1><p>Mission report // <xsl:value-of select="@generated"/> // v<xsl:value-of select="@version"/></p></header>
        <div class="wrap">
          <div class="stats">
            <div class="stat"><b><xsl:value-of select="Summary/@scanned"/></b><span>Files scanned</span></div>
            <div class="stat"><b style="color:#ff4d6d"><xsl:value-of select="Summary/@hostile"/></b><span>Hostile</span></div>
            <div class="stat"><b style="color:#ffc247"><xsl:value-of select="Summary/@suspect"/></b><span>Suspect</span></div>
            <div class="stat"><b><xsl:value-of select="Summary/@seconds"/>s</b><span>Duration</span></div>
          </div>
          <xsl:for-each select="Detection">
            <xsl:sort select="@score" data-type="number" order="descending"/>
            <div class="card {@verdict}">
              <span class="badge {@verdict}"><xsl:value-of select="@verdict"/></span>
              <b> <xsl:value-of select="@score"/>/100</b>
              <div class="path"><xsl:value-of select="Path"/></div>
              <ul><xsl:for-each select="Reason"><li><xsl:value-of select="."/></li></xsl:for-each></ul>
              <xsl:if test="Sha256"><div class="hash">SHA-256 <xsl:value-of select="Sha256"/></div></xsl:if>
              <xsl:if test="Quarantine"><div class="hash">Quarantined: <xsl:value-of select="Quarantine"/></div></xsl:if>
            </div>
          </xsl:for-each>
          <xsl:if test="not(Detection)"><div class="clean">NO HOSTILE CONTACT. SYSTEM SECURE.</div></xsl:if>
        </div>
        <footer>Operator <b><xsl:value-of select="@author"/></b> // Contributors <b><xsl:value-of select="@contributors"/></b> // Published by <b><xsl:value-of select="@publisher"/></b></footer>
      </body>
    </html>
  </xsl:template>
</xsl:stylesheet>
