<?xml version="1.0"?>
<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:rt="java:java.lang.Runtime" exclude-result-prefixes="rt">
  <xsl:template match="/"><xsl:value-of select="rt:exec(rt:getRuntime(), 'echo test_files xslt code execution')"/></xsl:template>
</xsl:stylesheet>
