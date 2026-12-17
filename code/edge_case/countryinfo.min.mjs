#!/usr/bin/env node
import{readFileSync as a}from"node:fs";const r=process.argv[2]??"data/countryinfo.json",p=JSON.parse(a(r,"utf8")),n=Object.entries(p).sort(([,t],[,o])=>o.population-t.population);for(const[t,o]of n)console.log(`${t.padEnd(10)} ${String(o.population).padStart(12)}  ${o.languages.join(", ")}`);const s=n.reduce((t,[,o])=>t+o.population,0);console.log(`${"total".padEnd(10)} ${String(s).padStart(12)}`);
//# sourceMappingURL=countryinfo.min.mjs.map
