# Test list comprehension taint propagation
tainted = [x for x in source()]
sink(tainted)

# Test with condition in comprehension
filtered = [y for y in source() if y > 0]
sink(filtered)

# Test dict comprehension
d = {k: v for k, v in source()}
sink(d)
