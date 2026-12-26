Trace Commands
==============

trace site
----------

Combine DNS delegation tracing, hop-by-hop traceroute and the layered blocking
diagnosis into one table.  Rows are grouped by ``stage`` (``dns``, ``path``,
``layer``) and end with a ``summary`` row naming the first failing layer::

   nadzoring trace site example.com
   nadzoring trace site example.com --max-hops 20 --sudo
