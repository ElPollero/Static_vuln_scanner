# Test for loop taint propagation
items = source()
for item in items:
    sink(item)

# Test with safe iteration
safe_items = ["a", "b", "c"]
for safe_item in safe_items:
    sink(safe_item)
