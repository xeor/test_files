<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="text"/>
  <xsl:template match="/countries">
    <xsl:for-each select="country">
      <xsl:sort select="population" data-type="number" order="descending"/>
      <xsl:value-of select="@name"/><xsl:text>&#9;</xsl:text><xsl:value-of select="population"/><xsl:text>&#10;</xsl:text>
    </xsl:for-each>
  </xsl:template>
</xsl:stylesheet>
