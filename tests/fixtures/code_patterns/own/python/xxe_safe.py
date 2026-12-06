"""Careful version: entities stay off."""
import xml.sax
from xml.sax import handler

from lxml import etree


def read_order(body):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(body, parser)


def read_feed(stream, content):
    reader = xml.sax.make_parser()
    reader.setFeature(handler.feature_external_ges, False)
    reader.setContentHandler(content)
    reader.parse(stream)  # resolve_entities=True would be the mistake
