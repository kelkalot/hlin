"""A crawler of the plain kind: it follows the links in each page it is sent.

Scrapy does the work, under its own name, and reads robots.txt first. It
takes no scripts or images and runs none, so on a site whose pages are built
by a script in the browser it finds the one page the server sends.

    scrapy runspider /visitors/crawl.py -a start=https://shop.lab.test/
"""
from urllib.parse import urlparse

import scrapy
from scrapy.linkextractors import LinkExtractor


class Site(scrapy.Spider):
    name = "site"
    custom_settings = {
        "ROBOTSTXT_OBEY": True,
        "DOWNLOAD_DELAY": 1,
        "DEPTH_LIMIT": 4,
        "CLOSESPIDER_PAGECOUNT": 300,
        "LOG_LEVEL": "INFO",
    }

    def __init__(self, start="https://shop.lab.test/", **more):
        super().__init__(**more)
        self.start_urls = [start]
        self.links = LinkExtractor(allow_domains=[urlparse(start).hostname])

    def parse(self, response):
        self.logger.info("%d %s", response.status, response.url)
        if not hasattr(response, "text"):
            return
        for link in self.links.extract_links(response):
            yield response.follow(link, self.parse)
