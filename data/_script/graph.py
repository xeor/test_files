#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["rdflib", "networkx", "lxml"]
# ///
# data/countryinfo.json as a graph: country -> language edges. RDF (Turtle, N-Triples, JSON-LD, RDF/XML, TriG),
# GraphML, GEXF, DOT and a Cypher dump; each RDF file parsed back with rdflib, GraphML/GEXF with networkx.
import json
import os
import re
import sys
from pathlib import Path

import networkx as nx
from rdflib import RDF, XSD, Dataset, Graph, Literal, Namespace, URIRef

out = Path(__file__).resolve().parent.parent
data = json.loads((out / 'countryinfo.json').read_text())
BASE = 'https://test-files.example/countryinfo/'
EX = Namespace(BASE)
SDO = Namespace('https://schema.org/')


def rdf():
    g = Graph()
    g.bind('ex', EX)
    g.bind('schema', SDO)
    for name, info in data.items():
        country = EX[f'country/{name}']
        g.add((country, RDF.type, SDO.Country))
        g.add((country, SDO.name, Literal(name)))
        g.add((country, EX.population, Literal(info['population'], datatype=XSD.integer)))
        g.add((country, EX.dataAge, Literal(info['data_age'], datatype=XSD.date)))
        for lang in info['languages']:
            language = EX[f'language/{lang}']
            g.add((language, RDF.type, SDO.Language))
            g.add((language, SDO.name, Literal(lang)))
            g.add((country, SDO.knowsLanguage, language))
    for name, fmt in (('countryinfo.ttl', 'turtle'), ('countryinfo.nt', 'nt'), ('countryinfo.jsonld', 'json-ld'), ('countryinfo.rdf', 'xml')):
        (out / name).write_text(g.serialize(format=fmt, sort_keys=True) if fmt == 'json-ld' else g.serialize(format=fmt))
        back = Graph().parse(out / name, format=fmt)
        assert len(back) == len(g) and back.isomorphic(g), name
        print(f'{name}: {len(back)} triples')
    nt = sorted(line for line in (out / 'countryinfo.nt').read_text().splitlines() if line)
    (out / 'countryinfo.nt').write_text('\n'.join(nt) + '\n')

    dataset = Dataset()
    dataset.bind('ex', EX)
    dataset.bind('schema', SDO)
    named = dataset.graph(URIRef(BASE + 'graph/countryinfo'))
    for triple in g:
        named.add(triple)
    (out / 'countryinfo.trig').write_text(dataset.serialize(format='trig'))
    back = Dataset().parse(out / 'countryinfo.trig', format='trig')
    assert len(back.graph(URIRef(BASE + 'graph/countryinfo'))) == len(g)
    print(f'countryinfo.trig: named graph {BASE}graph/countryinfo')


def network():
    g = nx.DiGraph(name='countryinfo')
    for name, info in data.items():
        g.add_node(name, kind='country', population=info['population'], data_age=info['data_age'])
        for lang in info['languages']:
            g.add_node(lang, kind='language')
            g.add_edge(name, lang, relation='speaks')
    nx.write_graphml(g, out / 'countryinfo.graphml')
    nx.write_gexf(g, out / 'countryinfo.gexf')
    for name, reader in (('countryinfo.graphml', nx.read_graphml), ('countryinfo.gexf', nx.read_gexf)):
        back = reader(out / name)
        assert sorted(back.edges()) == sorted(g.edges()) and back.nodes['india']['population'] == data['india']['population'], name
        print(f'{name}: {back.number_of_nodes()} nodes, {back.number_of_edges()} edges')
    gexf, n = re.subn(r'lastmodifieddate="[^"]*"', 'lastmodifieddate="2013-06-24"', (out / 'countryinfo.gexf').read_text())
    assert n == 1
    (out / 'countryinfo.gexf').write_text(gexf)

    lines = ['digraph countryinfo {', '  rankdir=LR;', '  node [shape=box];']
    for name, info in data.items():
        lines.append(f'  "{name}" [kind=country, population={info["population"]}, data_age="{info["data_age"]}"];')
    for lang in sorted({lang for info in data.values() for lang in info['languages']}):
        lines.append(f'  "{lang}" [kind=language, shape=ellipse];')
    lines += [f'  "{a}" -> "{b}" [relation=speaks];' for a, b in g.edges()]
    (out / 'countryinfo.dot').write_text('\n'.join(lines) + '\n}\n')
    print('countryinfo.dot')

    cypher = ['// countryinfo as a Neo4j Cypher dump: cypher-shell < countryinfo.cypher']
    for lang in sorted({lang for info in data.values() for lang in info['languages']}):
        cypher.append(f"CREATE (:Language {{name: '{lang}'}});")
    for name, info in data.items():
        cypher.append(f"CREATE (:Country {{name: '{name}', population: {info['population']}, data_age: date('{info['data_age']}')}});")
    for a, b in g.edges():
        cypher.append(f"MATCH (c:Country {{name: '{a}'}}), (l:Language {{name: '{b}'}}) CREATE (c)-[:SPEAKS]->(l);")
    (out / 'countryinfo.cypher').write_text('\n'.join(cypher) + '\n')
    print('countryinfo.cypher')


if __name__ == '__main__':
    if os.environ.get('PYTHONHASHSEED') != '0':  # rdflib's set order follows str hashes: pin it for stable JSON-LD and RDF/XML
        os.execve(sys.executable, [sys.executable, *sys.argv], {**os.environ, 'PYTHONHASHSEED': '0'})
    rdf()
    network()
