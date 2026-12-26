HTTP Commands
=============

.. code-block:: bash

   nadzoring http --help

http status
-----------

Fetch URLs and report status code, timing, redirect count and size::

   nadzoring http status https://example.com --no-redirects
   nadzoring http status -X POST https://example.com/api

http headers
------------

List all response headers.  With ``--security`` the command returns the
security-header score, missing headers and deprecated headers::

   nadzoring http headers https://example.com
   nadzoring http headers https://example.com --security

http methods
------------

Probe OPTIONS/HEAD/GET and report the Allow header::

   nadzoring http methods https://example.com

http sitemap
------------

Read ``/sitemap.xml`` (or a given sitemap URL), follow one level of sitemap
indexes and HEAD-check listed URLs::

   nadzoring http sitemap https://example.com --max-urls 50
