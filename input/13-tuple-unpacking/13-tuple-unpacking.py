# 'a' gets tainted data, 'b' gets safe data
a, b = source(), "safe"

# This should trigger a vulnerability
sink(a)

# This should NOT trigger a vulnerability
sink(b)