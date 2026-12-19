<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:exsl="http://exslt.org/common" extension-element-prefixes="exsl">
  <xsl:template match="/">
    <exsl:document href="test_files_xslt_written.txt" method="text">test_files xslt file write</exsl:document>
  </xsl:template>
</xsl:stylesheet>
