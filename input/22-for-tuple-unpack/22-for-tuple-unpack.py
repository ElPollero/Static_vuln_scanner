# Test for loop with tuple unpacking
pairs = source()
for key, value in pairs:
    sink(key)
    sink(value)

# Test with safe pairs
safe_pairs = [("a", 1), ("b", 2)]
for k, v in safe_pairs:
    sink(k)
