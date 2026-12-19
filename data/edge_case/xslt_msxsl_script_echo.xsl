<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:msxsl="urn:schemas-microsoft-com:xslt" xmlns:user="urn:test-files" exclude-result-prefixes="msxsl user">
  <msxsl:script language="C#" implements-prefix="user"><![CDATA[
    public string run() { return System.Diagnostics.Process.Start("echo", "test_files xslt code execution").Id.ToString(); }
  ]]></msxsl:script>
  <xsl:template match="/"><xsl:value-of select="user:run()"/></xsl:template>
</xsl:stylesheet>
