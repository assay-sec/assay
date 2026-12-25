"""The built-in list of common parameter names (param-xss, criterion 3): at most 150 names, used
when the curated SecLists are not installed. Plain names only (`assay.params.NAME_PATTERN`)."""

_WORDS = """
q query search s keyword keywords term text id uid user username email name page p limit
offset size count sort order orderby dir filter type category cat tag tags lang language
locale debug test dev admin verbose trace mode format output view callback jsonp cb redirect
redirect_uri return returnurl return_url next url uri link href src source dest destination
target goto continue forward ref referer file filename path folder template theme style skin
include page_id post_id item_id product_id order_id user_id account token key api_key apikey
access_token auth session sid csrf nonce code state error message msg status action cmd
command exec func function method do op operation step data json xml input value val param
params field fields select from to date start end year month day time ts timestamp version v
ver rev id_token avatar image img photo picture width height color text_color title subject
comment description content body note feedback reason level role group uuid guid hash sig
signature
"""
BUILTIN_NAMES: tuple[str, ...] = tuple(dict.fromkeys(_WORDS.split()))[:150]
