x = source()
x = clean(x)
# At this point, x is sanitized
sink(x) 

# Now we dirty it again
x = source()
# This sink should trigger a RAW vulnerability (no sanitizers listed)
sink(x)