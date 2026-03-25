# Test full qualified name support
# Simulate imported objects (in real code these would be imports or parameters)
request = get_request_object()
user = get_user_object()
html = get_html_module()

data = request.GET
response = HttpResponse(data)

# Test nested attributes
file_path = user.input.path
open(file_path)

# Test qualified sanitizer
clean_data = html.escape(request.POST)
render(clean_data)
