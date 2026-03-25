# Test try/except path merging
try:
    x = source()
except:
    x = "safe"
sink(x)

# Test finally block
try:
    y = source()
finally:
    sink(y)
