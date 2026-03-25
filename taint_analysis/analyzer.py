"""
Main taint analyzer implementation.
Performs static taint analysis on Python AST to detect security vulnerabilities.
"""

import ast
from typing import Dict, List, Set, Tuple
from .models import Pattern, TaintFlow, TaintInfo, Vulnerability


class TaintAnalyzer:
    """Main class for taint analysis of Python code."""
    
    def __init__(self, patterns: List[Pattern]):
        self.patterns = patterns
        self.taint_map: Dict[str, TaintInfo] = {}
        self.vulnerabilities: List[Vulnerability] = []
        self.uninitialized_vars: Set[str] = set()
        self.path_uninitialized: Set[str] = set()
        self.control_taint_stack: List[TaintInfo] = []
        self.branch_sanitizers: List[Dict[str, List[Tuple[str, int]]]] = []
        
    def analyze(self, ast_tree: ast.Module) -> List[Dict]:
        """
        Main analysis entry point.
        Returns list of vulnerabilities in output format.
        """
        self._identify_uninitialized_vars(ast_tree)
        self._analyze_statements(ast_tree.body)
        return self._format_output()
    
    def _identify_uninitialized_vars(self, tree: ast.Module):
        """Identify variables that are used before being assigned (implicit sources)."""
        assigned_vars = set()
        used_vars = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                assigned_vars.add(node.id)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                used_vars.add(node.id)

        self.uninitialized_vars = used_vars - assigned_vars
    
    def _analyze_statements(self, statements: List[ast.stmt]):
        """Analyze a list of statements sequentially."""
        for stmt in statements:
            self._analyze_statement(stmt)
    
    def _analyze_statement(self, stmt: ast.stmt):
        """Analyze a single statement."""
        if isinstance(stmt, ast.Assign):
            self._analyze_assign(stmt)
        elif isinstance(stmt, ast.AugAssign):
            self._analyze_aug_assign(stmt)
        elif isinstance(stmt, ast.Expr):
            self._analyze_expr_stmt(stmt)
        elif isinstance(stmt, ast.If):
            self._analyze_if(stmt)
        elif isinstance(stmt, ast.While):
            self._analyze_while(stmt)
        elif isinstance(stmt, ast.For):
            self._analyze_for(stmt)
        elif isinstance(stmt, ast.Try):
            self._analyze_try(stmt)
    
    def _apply_implicit_flows(self, taint: TaintInfo) -> TaintInfo:
        """
        Helper method to apply implicit flows from control taint stack.
        Returns a new TaintInfo with implicit flows merged in.
        """
        if not self._control_is_tainted():
            return taint
        
        ctrl_union = TaintInfo()
        for t in self.control_taint_stack:
            ctrl_union = ctrl_union.merge(t)

        implicit_info = TaintInfo()
        for f in ctrl_union.flows:
            pattern = next((p for p in self.patterns if p.vulnerability == f.pattern_name), None)
            if pattern and pattern.implicit:
                all_sanitizers = []
                # First: sanitizers from 'then' branches (innermost to outermost)
                for branch_sans_dict in reversed(self.branch_sanitizers):
                    for pattern_name, sanitizers in branch_sans_dict.items():
                        for san in sanitizers:
                            if san not in all_sanitizers:
                                all_sanitizers.append(san)
                
                # Then: same-pattern sanitizers from nested control flows (inner-to-outer)
                for t in reversed(self.control_taint_stack):
                    for ctrl_f in t.flows:
                        if ctrl_f.pattern_name == f.pattern_name:
                            for san in ctrl_f.sanitizers:
                                if san not in all_sanitizers:
                                    all_sanitizers.append(san)
                
                newf = TaintFlow(
                    source=f.source,
                    pattern_name=f.pattern_name,
                    sanitizers=all_sanitizers,
                    implicit=True
                )
                implicit_info.flows.append(newf)

        return taint.merge(implicit_info)
    
    def _assign_to_target(self, target: ast.expr, taint: TaintInfo):
        """
        Helper method to assign taint to a target (handles Name, Attribute, Subscript, Tuple).
        This centralizes assignment logic for reuse across different statement types.
        """
        if isinstance(target, ast.Name):
            self._check_sink_assignment(target, taint)
            self.taint_map[target.id] = taint
        
        elif isinstance(target, ast.Tuple):
            # For tuple targets, propagate the taint to all elements
            # (caller should handle element-wise assignment if needed)
            for elt in target.elts:
                self._assign_to_target(elt, taint)
        
        elif isinstance(target, ast.Attribute):
            self._check_attribute_sink(target, taint)
            if isinstance(target.value, ast.Name):
                base_name = target.value.id
                if base_name in self.taint_map:
                    self.taint_map[base_name] = self.taint_map[base_name].merge(taint)
                else:
                    self.taint_map[base_name] = taint
        
        elif isinstance(target, ast.Subscript):
            self._check_subscript_sink(target, taint)
            if isinstance(target.value, ast.Name):
                container_name = target.value.id
                index_taint = self._get_expr_taint(target.slice)
                combined_taint = taint.merge(index_taint)
                if container_name in self.taint_map:
                    self.taint_map[container_name] = self.taint_map[container_name].merge(combined_taint)
                else:
                    self.taint_map[container_name] = combined_taint
    
    def _analyze_assign(self, assign: ast.Assign):
        """Analyze assignment statement: target = value."""
        # Get taint from the value expression
        value_taint = self._get_expr_taint(assign.value)
        
        # Apply implicit flows if inside a tainted control structure
        value_taint = self._apply_implicit_flows(value_taint)
        
        # Assign taint to all targets
        for target in assign.targets:
            if isinstance(target, ast.Tuple) and isinstance(assign.value, ast.Tuple):
                # Handle tuple unpacking with matching elements: a, b = expr1, expr2
                if len(target.elts) == len(assign.value.elts):
                    for tgt_elt, val_elt in zip(target.elts, assign.value.elts):
                        elt_taint = self._get_expr_taint(val_elt)
                        elt_taint = self._apply_implicit_flows(elt_taint)
                        self._assign_to_target(tgt_elt, elt_taint)
                else:
                    # Size mismatch: propagate value taint to all targets
                    self._assign_to_target(target, value_taint)
            else:
                # Regular assignment (including tuple unpacking from non-tuple value)
                self._assign_to_target(target, value_taint)
    
    def _analyze_aug_assign(self, aug_assign: ast.AugAssign):
        """Analyze augmented assignment: target += value, target -= value, etc."""
        # Get taint from the value being operated with
        value_taint = self._get_expr_taint(aug_assign.value)
        
        # Get existing taint from the target (e.g., x in x += y)
        target_taint = self._get_expr_taint(aug_assign.target)
        
        # Merge both taints (augmented assignment reads and writes the target)
        combined_taint = target_taint.merge(value_taint)
        
        # Apply implicit flows if inside tainted control
        combined_taint = self._apply_implicit_flows(combined_taint)
        
        # Assign the combined taint back to the target
        self._assign_to_target(aug_assign.target, combined_taint)
    
    def _analyze_try(self, try_stmt: ast.Try):
        """Analyze try/except/finally with path-sensitive merging."""
        taint_before = {var: info.copy() for var, info in self.taint_map.items()}
        
        # Analyze try block
        self._analyze_statements(try_stmt.body)
        taint_after_try = {var: info.copy() for var, info in self.taint_map.items()}
        
        # Analyze each except handler
        taint_after_handlers = []
        for handler in try_stmt.handlers:
            self.taint_map = {var: info.copy() for var, info in taint_before.items()}
            self._analyze_statements(handler.body)
            taint_after_handlers.append({var: info.copy() for var, info in self.taint_map.items()})
        
        # Merge all paths (try + all except handlers)
        all_states = [taint_after_try] + taint_after_handlers
        all_vars = set()
        for state in all_states:
            all_vars.update(state.keys())
        all_vars.update(taint_before.keys())
        
        merged_taint = {}
        for var in all_vars:
            var_taint = TaintInfo()
            for state in all_states:
                if var in state:
                    var_taint = var_taint.merge(state[var])
                else:
                    # Variable might not exist in this path
                    var_taint = var_taint.merge(taint_before.get(var, TaintInfo()))
            merged_taint[var] = var_taint
        
        self.taint_map = merged_taint
        
        # Analyze finally block if present (executes in all cases)
        if try_stmt.finalbody:
            self._analyze_statements(try_stmt.finalbody)
    
    def _analyze_expr_stmt(self, expr_stmt: ast.Expr):
        """Analyze expression statement (e.g., function call without assignment)."""
        if isinstance(expr_stmt.value, ast.Call):
            self._check_sink_call(expr_stmt.value)
    
    def _analyze_if(self, if_stmt: ast.If):
        """Analyze if statement with path-sensitive analysis."""
        # Dead code elimination: detect constant conditions
        if isinstance(if_stmt.test, ast.Constant):
            if if_stmt.test.value:  # if True:
                self._analyze_statements(if_stmt.body)
                return
            else:  # if False:
                self._analyze_statements(if_stmt.orelse)
                return
        
        taint_before = {var: info.copy() for var, info in self.taint_map.items()}
        
        cond_taint = self._get_expr_taint(if_stmt.test) if hasattr(if_stmt, 'test') else TaintInfo()
        self.control_taint_stack.append(cond_taint)
        
        # Extract sanitizers from condition for 'then' branch, grouped by pattern
        # Only consider sanitizers from non-implicit flows (the value itself).
        then_sanitizers_by_pattern = {}

        for flow in cond_taint.flows:
            if flow.implicit:
                continue
            if flow.pattern_name not in then_sanitizers_by_pattern:
                then_sanitizers_by_pattern[flow.pattern_name] = []
            for san in flow.sanitizers:
                if san not in then_sanitizers_by_pattern[flow.pattern_name]:
                    then_sanitizers_by_pattern[flow.pattern_name].append(san)

        # Push sanitizers for 'then' branch
        self.branch_sanitizers.append(then_sanitizers_by_pattern)

        # Analyze the 'if' branch
        self._analyze_statements(if_stmt.body)
        taint_after_if = {var: info.copy() for var, info in self.taint_map.items()}

        # pop branch sanitizers and condition taint
        self.branch_sanitizers.pop()
        self.control_taint_stack.pop()
        
        # Reset to state before branching and analyze 'else' branch
        self.taint_map = {var: info.copy() for var, info in taint_before.items()}
        self.control_taint_stack.append(cond_taint)
        
        self._analyze_statements(if_stmt.orelse)
        taint_after_else = {var: info.copy() for var, info in self.taint_map.items()}

        # pop condition taint
        self.control_taint_stack.pop()
        
        # Merge the results: taint from both paths
        all_vars = set(taint_before.keys()) | set(taint_after_if.keys()) | set(taint_after_else.keys())
        
        merged_taint = {}
        for var in all_vars:
            before_taint = taint_before.get(var, TaintInfo())
            if_taint = taint_after_if.get(var, before_taint)
            else_taint = taint_after_else.get(var, before_taint)
            
            # Merge: variable has taint from both paths
            merged_taint[var] = if_taint.merge(else_taint)
        
        # Update taint map with merged state
        self.taint_map = merged_taint

        # Track variables that are present in some branches but not in others
        # These variables may be uninitialized in some execution paths
        newly_path_uninit = set()
        for var in all_vars:
            in_if = var in taint_after_if
            in_else = var in taint_after_else
            # if var was present before branch, consider that too
            in_before = var in taint_before
            # If variable is not present in both branches (i.e., present in at most one),
            # it may be uninitialized in the other path
            if not (in_if and in_else):
                # but if it existed before the branch, it's not uninitialized globally
                if not in_before:
                    newly_path_uninit.add(var)

        # Update path_uninitialized for subsequent analysis
        # Merge with existing path_uninitialized (to be conservative)
        self.path_uninitialized |= newly_path_uninit
    
    def _analyze_for(self, for_stmt: ast.For):
        """Analyze for loop using fixpoint iteration similar to while."""
        initial_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in self.taint_map.items()}
        prev_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in self.taint_map.items()}

        max_iters = 6
        union_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in prev_state.items()}

        # Get taint from the iterable
        iter_taint = self._get_expr_taint(for_stmt.iter)
        
        for _ in range(max_iters):
            # Assign taint from iterable to loop variable
            if isinstance(for_stmt.target, ast.Name):
                self.taint_map[for_stmt.target.id] = iter_taint.copy()
            elif isinstance(for_stmt.target, ast.Tuple):
                # Handle tuple unpacking in for loops: for a, b in items:
                for elt in for_stmt.target.elts:
                    if isinstance(elt, ast.Name):
                        self.taint_map[elt.id] = iter_taint.copy()
            
            # Push control taint (the iterator might be tainted)
            self.control_taint_stack.append(iter_taint)
            
            self._analyze_statements(for_stmt.body)
            
            # Pop control taint
            self.control_taint_stack.pop()

            changed = False
            vars_now = set(self.taint_map.keys()) | set(prev_state.keys())
            for var in vars_now:
                cur_flows = self.taint_map.get(var, TaintInfo()).flows
                prev_flows = prev_state.get(var, TaintInfo()).flows

                cur_set = set((f.source, f.pattern_name, tuple(f.sanitizers), f.implicit) for f in cur_flows)
                prev_set = set((f.source, f.pattern_name, tuple(f.sanitizers), f.implicit) for f in prev_flows)

                if cur_set != prev_set:
                    changed = True
                    break

            if not changed:
                break

            prev_state = {k: v.copy() for k, v in self.taint_map.items()}

            for var, info in self.taint_map.items():
                if var in union_state:
                    union_state[var] = union_state[var].merge(info)
                else:
                    union_state[var] = info.copy()
        
        # Merge initial and observed states
        all_vars = set(initial_state.keys()) | set(union_state.keys())
        merged = {}
        for var in all_vars:
            before = initial_state.get(var, TaintInfo())
            observed = union_state.get(var, TaintInfo())
            merged[var] = before.merge(observed)
        self.taint_map = merged
    
    def _analyze_while(self, while_stmt: ast.While):
        """Analyze while loop using a fixpoint iteration to approximate unfolding."""
        initial_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in self.taint_map.items()}
        prev_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in self.taint_map.items()}

        max_iters = 6
        union_state: Dict[str, TaintInfo] = {k: v.copy() for k, v in prev_state.items()}

        for _ in range(max_iters):
            cond_taint = self._get_expr_taint(while_stmt.test) if hasattr(while_stmt, 'test') else TaintInfo()
            self.control_taint_stack.append(cond_taint)

            self._analyze_statements(while_stmt.body)
            # pop control taint for this iteration
            self.control_taint_stack.pop()

            changed = False
            # consider variables present in either map
            vars_now = set(self.taint_map.keys()) | set(prev_state.keys())
            for var in vars_now:
                cur_flows = self.taint_map.get(var, TaintInfo()).flows
                prev_flows = prev_state.get(var, TaintInfo()).flows

                cur_set = set((f.source, f.pattern_name, tuple(f.sanitizers), f.implicit) for f in cur_flows)
                prev_set = set((f.source, f.pattern_name, tuple(f.sanitizers), f.implicit) for f in prev_flows)

                if cur_set != prev_set:
                    changed = True
                    break

            if not changed:
                break

            prev_state = {k: v.copy() for k, v in self.taint_map.items()}

            # Merge current observed state into union_state
            for var, info in self.taint_map.items():
                if var in union_state:
                    union_state[var] = union_state[var].merge(info)
                else:
                    union_state[var] = info.copy()
        # After loop analysis, merge the initial pre-loop state and the union of
        # all observed iteration states so we conservatively capture flows that
        # may occur in any iteration or when the loop executes zero times.
        all_vars = set(initial_state.keys()) | set(union_state.keys())
        merged = {}
        for var in all_vars:
            before = initial_state.get(var, TaintInfo())
            observed = union_state.get(var, TaintInfo())
            merged[var] = before.merge(observed)
        self.taint_map = merged
    
    def _get_expr_taint(self, expr: ast.expr) -> TaintInfo:
        """Get taint information from an expression."""
        if isinstance(expr, ast.Name):
            return self._get_name_taint(expr)
        elif isinstance(expr, ast.Call):
            return self._get_call_taint(expr)
        elif isinstance(expr, ast.Compare):
            return self._get_compare_taint(expr)
        elif isinstance(expr, ast.BinOp):
            return self._get_binop_taint(expr)
        elif isinstance(expr, ast.BoolOp):
            return self._get_boolop_taint(expr)
        elif isinstance(expr, ast.UnaryOp):
            return self._get_unaryop_taint(expr)
        elif isinstance(expr, ast.Attribute):
            return self._get_attribute_taint(expr)
        elif isinstance(expr, ast.Subscript):
            return self._get_subscript_taint(expr)
        elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self._get_comprehension_taint(expr)
        elif isinstance(expr, ast.Constant):
            return TaintInfo()
        else:
            return TaintInfo()

    def _get_comprehension_taint(self, comp) -> TaintInfo:
        """Get taint from list/set/dict comprehensions and generator expressions."""
        result = TaintInfo()
        
        # Get taint from all iterables in generators
        for generator in comp.generators:
            iter_taint = self._get_expr_taint(generator.iter)
            result = result.merge(iter_taint)
            
            # Get taint from conditions (if any)
            for if_clause in generator.ifs:
                cond_taint = self._get_expr_taint(if_clause)
                result = result.merge(cond_taint)
        
        # Get taint from the element expression(s)
        if isinstance(comp, ast.DictComp):
            key_taint = self._get_expr_taint(comp.key)
            value_taint = self._get_expr_taint(comp.value)
            result = result.merge(key_taint).merge(value_taint)
        else:
            elt_taint = self._get_expr_taint(comp.elt)
            result = result.merge(elt_taint)
        
        return result
    
    def _get_compare_taint(self, compare: ast.Compare) -> TaintInfo:
        """Get taint from comparison expressions (e.g., a == b)."""
        result = TaintInfo()
        result = result.merge(self._get_expr_taint(compare.left))
        for comp in compare.comparators:
            result = result.merge(self._get_expr_taint(comp))
        return result
    
    def _get_name_taint(self, name: ast.Name) -> TaintInfo:
        """Get taint for a variable name."""
        var_name = name.id
        
        # Start with existing taint if any
        result = TaintInfo()
        if var_name in self.taint_map:
            result = self.taint_map[var_name].copy()
        
        # Check if this variable is uninitialized (not in taint_map and in Load context)
        # or if it was determined to be possibly uninitialized on some path
        # This is path-sensitive: if variable is not in taint_map at this point, it's uninitialized in this path
        is_uninitialized_here = ((var_name not in self.taint_map and isinstance(name.ctx, ast.Load))
                     or (var_name in self.path_uninitialized))
        
        # Check if this variable name is itself a source in any pattern
        # OR if it's an uninitialized variable (which is a source for all patterns at point of use)
        if var_name in self.uninitialized_vars or is_uninitialized_here:
            # Create a flow for each pattern with the CURRENT line number
            for pattern in self.patterns:
                # Avoid duplicate flows for the same source/pattern
                already_has = any(f.source == (var_name, name.lineno) and f.pattern_name == pattern.vulnerability 
                                for f in result.flows)
                if not already_has:
                    flow = TaintFlow(
                        source=(var_name, name.lineno),
                        pattern_name=pattern.vulnerability,
                        implicit=(pattern.implicit and self._control_is_tainted())
                    )
                    result.flows.append(flow)
        else:
            # Check if it's explicitly a source in any pattern
            for pattern in self.patterns:
                if var_name in pattern.sources:
                    # Don't match if this name is just a prefix of a qualified name in sources
                    # e.g., don't match 'request' if only 'request.GET' is a source
                    is_prefix_of_qualified = any(
                        src != var_name and src.startswith(var_name + '.')
                        for src in pattern.sources
                    )
                    if is_prefix_of_qualified:
                        continue
                    
                    # Avoid duplicate flows
                    already_has = any(f.source == (var_name, name.lineno) and f.pattern_name == pattern.vulnerability 
                                    for f in result.flows)
                    if not already_has:
                        # This variable is a source for this pattern - create taint flow
                        flow = TaintFlow(
                            source=(var_name, name.lineno),
                            pattern_name=pattern.vulnerability,
                            implicit=(pattern.implicit and self._control_is_tainted())
                        )
                        result.flows.append(flow)
        
        return result
    
    def _get_call_taint(self, call: ast.Call) -> TaintInfo:
        """Get taint from a function call."""
        func_name = self._get_func_name(call.func)
        
        # Also get the full qualified name if it's an attribute (e.g., "requests.get")
        full_func_name = ""
        if isinstance(call.func, ast.Attribute):
            full_func_name = self._get_full_attribute_name(call.func)
        
        # Start with empty result
        result = TaintInfo()
        
        # Check if this is a source function (both short name and full name)
        for pattern in self.patterns:
            if func_name in pattern.sources or full_func_name in pattern.sources:
                source_name = full_func_name if full_func_name in pattern.sources else func_name
                flow = TaintFlow(
                    source=(source_name, call.lineno),
                    pattern_name=pattern.vulnerability,
                    implicit=(pattern.implicit and self._control_is_tainted())
                )
                result.flows.append(flow)
        
        # For method calls (obj.method()), propagate taint from the object
        if isinstance(call.func, ast.Attribute):
            obj_taint = self._get_expr_taint(call.func.value)
            result = result.merge(obj_taint)

        # Preserve any source flows collected so far (they represent taint
        # introduced by the call target itself). We'll merge these with
        # argument-derived flows later.
        source_flows = result.copy()
        
        # If we found source flows, keep them but continue to collect/merge
        # argument taint so that functions that introduce taint do not hide
        # sanitized or propagated argument flows produced inside calls.
        
        # Collect taint from arguments
        arg_taint = self._get_args_taint(call.args)
        
        if arg_taint.is_tainted:
            # Build argument-derived result, applying sanitizers where relevant
            arg_result = TaintInfo()
            for flow in arg_taint.flows:
                pattern = next((p for p in self.patterns if p.vulnerability == flow.pattern_name), None)
                # Check both short and full function names as sanitizers
                is_sanitizer = pattern and (func_name in pattern.sanitizers or full_func_name in pattern.sanitizers)
                if is_sanitizer:
                    sanitized_flow = flow.copy()
                    san_name = full_func_name if full_func_name in pattern.sanitizers else func_name
                    if (san_name, call.lineno) not in sanitized_flow.sanitizers:
                        sanitized_flow.sanitizers.append((san_name, call.lineno))
                    seen = []
                    for s in sanitized_flow.sanitizers:
                        if s not in seen:
                            seen.append(s)
                    sanitized_flow.sanitizers = seen
                    arg_result.flows.append(sanitized_flow)
                else:
                    arg_result.flows.append(flow.copy())

            # Merge source flows with argument-derived flows
            merged_with_sources = arg_result.merge(source_flows)
            # Check sinks (report vulnerabilities if any)
            self._check_sink_call(call)
            return merged_with_sources
        
        # Not a sanitizer/sink case: prefer argument-derived flows first,
        # then source-introduced flows to match expected ordering.
        merged = arg_taint.merge(source_flows)
        # Ensure sink calls are checked even if arguments are not tainted
        self._check_sink_call(call)
        return merged
    
    def _get_binop_taint(self, binop: ast.BinOp) -> TaintInfo:
        """Get taint from binary operation (e.g., a + b)."""
        # Constant propagation: if both operands are constants, result is not tainted
        if isinstance(binop.left, ast.Constant) and isinstance(binop.right, ast.Constant):
            return TaintInfo()
        
        left_taint = self._get_expr_taint(binop.left)
        right_taint = self._get_expr_taint(binop.right)
        
        # If either operand is tainted, result is tainted
        if left_taint.is_tainted or right_taint.is_tainted:
            merged = left_taint.merge(right_taint)
            return merged
        return TaintInfo()
    
    def _get_boolop_taint(self, boolop: ast.BoolOp) -> TaintInfo:
        """Get taint from boolean operations (and/or)."""
        result = TaintInfo()
        # Conservatively merge taint from all operands
        for value in boolop.values:
            result = result.merge(self._get_expr_taint(value))
        return result
    
    def _get_unaryop_taint(self, unaryop: ast.UnaryOp) -> TaintInfo:
        """Get taint from unary operation (e.g., -a, not a)."""
        return self._get_expr_taint(unaryop.operand)
    
    def _get_attribute_taint(self, attr: ast.Attribute) -> TaintInfo:
        """Get taint from attribute access (e.g., obj.attr)."""
        # Get taint from the base object
        base_taint = self._get_expr_taint(attr.value)
        
        # Build the full qualified name (e.g., "request.GET", "os.path.basename")
        full_name = self._get_full_attribute_name(attr)
        
        # Check if the full qualified name is a source
        for pattern in self.patterns:
            if full_name in pattern.sources:
                already_exists = any(
                    f.source[0] == full_name and f.pattern_name == pattern.vulnerability
                    for f in base_taint.flows
                )
                if not already_exists:
                    flow = TaintFlow(
                        source=(full_name, attr.lineno),
                        pattern_name=pattern.vulnerability,
                        implicit=(pattern.implicit and self._control_is_tainted())
                    )
                    base_taint.flows.append(flow)
        
        return base_taint
    
    def _get_subscript_taint(self, subscript: ast.Subscript) -> TaintInfo:
        """Get taint from subscript (e.g., list[index])."""
        # Get taint from container
        container_taint = self._get_expr_taint(subscript.value)
        
        # Also get taint from index (it can propagate)
        index_taint = self._get_expr_taint(subscript.slice)
        
        # Merge both
        result = container_taint.merge(index_taint)
        
        # Check if the container name is a source
        if isinstance(subscript.value, ast.Name):
            container_name = subscript.value.id
            for pattern in self.patterns:
                if container_name in pattern.sources:
                    # Check if we already have a flow from this source for this pattern
                    # (can happen if variable is both uninitialized AND explicit source)
                    already_exists = any(
                        f.source[0] == container_name and f.pattern_name == pattern.vulnerability
                        for f in result.flows
                    )
                    if not already_exists:
                        flow = TaintFlow(
                            source=(container_name, subscript.lineno),
                            pattern_name=pattern.vulnerability,
                            implicit=(pattern.implicit and self._control_is_tainted())
                        )
                        result.flows.append(flow)
        
        return result
    
    def _get_args_taint(self, args: List[ast.expr]) -> TaintInfo:
        """Get combined taint from function arguments."""
        combined = TaintInfo()
        for arg in args:
            arg_taint = self._get_expr_taint(arg)
            combined = combined.merge(arg_taint)
        return combined
    
    def _check_sink_assignment(self, target: ast.Name, value_taint: TaintInfo):
        """Check if assignment to a variable is a sink."""
        var_name = target.id
        
        # Check if this variable name is a sink in any pattern
        for pattern in self.patterns:
            if var_name in pattern.sinks and value_taint.is_tainted:
                # This is a sink assignment - report vulnerabilities for flows of this pattern only
                for flow in value_taint.flows:
                    if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit" if flow.implicit else "explicit"
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (var_name, target.lineno), flow_type, flow.sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(var_name, target.lineno),
                                    flow_type=flow_type,
                                    sanitizers=flow.sanitizers
                                )
                                self.vulnerabilities.append(vuln)
    
    def _check_attribute_sink(self, target: ast.Attribute, value_taint: TaintInfo):
        """Check if assignment to an attribute is a sink."""
        attr_name = target.attr
        
        # Check if the attribute name is a sink
        for pattern in self.patterns:
            if attr_name in pattern.sinks and value_taint.is_tainted:
                for flow in value_taint.flows:
                    if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit" if flow.implicit else "explicit"
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (attr_name, target.lineno), flow_type, flow.sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(attr_name, target.lineno),
                                    flow_type=flow_type,
                                    sanitizers=flow.sanitizers
                                )
                                self.vulnerabilities.append(vuln)
        
        # Also check if the base object is a sink
        if isinstance(target.value, ast.Name):
            base_name = target.value.id
            for pattern in self.patterns:
                if base_name in pattern.sinks and value_taint.is_tainted:
                    for flow in value_taint.flows:
                        if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit" if flow.implicit else "explicit"
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (base_name, target.lineno), flow_type, flow.sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(base_name, target.lineno),
                                    flow_type=flow_type,
                                    sanitizers=flow.sanitizers
                                )
                                self.vulnerabilities.append(vuln)
    
    def _check_subscript_sink(self, target: ast.Subscript, value_taint: TaintInfo):
        """Check if assignment to a subscript is a sink."""
        # Check if the container is a sink
        if isinstance(target.value, ast.Name):
            container_name = target.value.id
            
            # FIRST: Report existing container taint (if container is already tainted)
            container_taint = self._get_name_taint(target.value) if isinstance(target.value, ast.Name) else TaintInfo()
            for pattern in self.patterns:
                if container_name in pattern.sinks and container_taint.is_tainted:
                    for flow in container_taint.flows:
                        if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit" if flow.implicit else "explicit"
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (container_name, target.lineno), flow_type, flow.sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(container_name, target.lineno),
                                    flow_type=flow_type,
                                    sanitizers=flow.sanitizers
                                )
                                self.vulnerabilities.append(vuln)
            
            # SECOND: The index can also taint the container (e.g., c[tainted_index] = value)
            index_taint = self._get_expr_taint(target.slice)
            for pattern in self.patterns:
                if container_name in pattern.sinks and index_taint.is_tainted:
                    for flow in index_taint.flows:
                        if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit" if flow.implicit else "explicit"
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (container_name, target.lineno), flow_type, flow.sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(container_name, target.lineno),
                                    flow_type=flow_type,
                                    sanitizers=flow.sanitizers
                                )
                                self.vulnerabilities.append(vuln)
            
            # THIRD: The value being assigned can taint the container
            for pattern in self.patterns:
                if container_name in pattern.sinks and value_taint.is_tainted:
                    for flow in value_taint.flows:
                        if flow.pattern_name == pattern.vulnerability:
                            vuln = Vulnerability(
                                vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                source=flow.source,
                                sink=(container_name, target.lineno),
                                flow_type="implicit" if flow.implicit else "explicit",
                                sanitizers=flow.sanitizers
                            )
                            self.vulnerabilities.append(vuln)
    
    def _check_sink_call(self, call: ast.Call):
        """Check if a function call is a sink and report vulnerabilities."""
        func_name = self._get_func_name(call.func)
        
        # Also get the full qualified name if it's an attribute (e.g., "requests.get")
        full_func_name = ""
        if isinstance(call.func, ast.Attribute):
            full_func_name = self._get_full_attribute_name(call.func)
        
        # Check each pattern
        for pattern in self.patterns:
            if func_name in pattern.sinks or full_func_name in pattern.sinks:
                sink_name = full_func_name if full_func_name in pattern.sinks else func_name
                # This is a sink - check if arguments are tainted
                any_reported = False
                for arg in call.args:
                    arg_taint = self._get_expr_taint(arg)
                    if arg_taint.is_tainted:
                        # Found vulnerabilities - one for each flow of this pattern!
                        for flow in arg_taint.flows:
                            if flow.pattern_name == pattern.vulnerability:
                                flow_type = "implicit" if flow.implicit else "explicit"
                                if not self._vuln_exists(pattern.vulnerability, flow.source, (sink_name, call.lineno), flow_type, flow.sanitizers):
                                    vuln = Vulnerability(
                                        vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                        source=flow.source,
                                        sink=(sink_name, call.lineno),
                                        flow_type=flow_type,
                                        sanitizers=flow.sanitizers
                                    )
                                    self.vulnerabilities.append(vuln)
                                    any_reported = True

                # If no argument was tainted but execution is under a tainted control
                # and the pattern allows implicit flows, report implicit vulnerabilities
                # coming from the control condition(s).
                if not any_reported and self._control_is_tainted() and pattern.implicit:
                    ctrl_union = TaintInfo()
                    for t in self.control_taint_stack:
                        ctrl_union = ctrl_union.merge(t)
                    for flow in ctrl_union.flows:
                        if flow.pattern_name == pattern.vulnerability:
                            flow_type = "implicit"
                            sanitizers = flow.sanitizers
                            if not self._vuln_exists(pattern.vulnerability, flow.source, (sink_name, call.lineno), flow_type, sanitizers):
                                vuln = Vulnerability(
                                    vulnerability=f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                                    source=flow.source,
                                    sink=(sink_name, call.lineno),
                                    flow_type=flow_type,
                                    sanitizers=sanitizers
                                )
                                self.vulnerabilities.append(vuln)
    
    def _get_func_name(self, func: ast.expr) -> str:
        """Extract function name from various function call formats."""
        if isinstance(func, ast.Name):
            return func.id
        elif isinstance(func, ast.Attribute):
            # For obj.method(), return "method"
            return func.attr
        return ""
    
    def _get_full_attribute_name(self, node: ast.expr) -> str:
        """
        Build the full qualified attribute name (e.g., 'request.GET', 'os.path.basename').
        Recursively constructs names like obj.attr1.attr2...
        """
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            base = self._get_full_attribute_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        return ""

    def _control_is_tainted(self) -> bool:
        """Return True if any control condition on the stack is tainted."""
        return any(t.is_tainted for t in self.control_taint_stack)

    def _vuln_exists(self, pattern_name: str, source: Tuple[str,int], sink: Tuple[str,int], flow_type: str, sanitizers: List[Tuple[str,int]]) -> bool:
        """Return True if an equivalent vulnerability has already been reported."""
        for v in self.vulnerabilities:
            base = v.vulnerability.rsplit('_', 1)[0] if '_' in v.vulnerability else v.vulnerability
            if base == pattern_name and v.source == source and v.sink == sink and v.flow_type == flow_type and v.sanitizers == sanitizers:
                return True
        return False
    
    def _format_output(self) -> List[Dict]:
        """Format vulnerabilities as JSON output."""
        # Group vulnerabilities by (vulnerability_base_name, source, sink)
        # This groups together flows for the same source-sink pair
        grouped: Dict[Tuple, List[Vulnerability]] = {}
        
        for vuln in self.vulnerabilities:
            # Extract base vulnerability name (without number)
            base_name = vuln.vulnerability.rsplit('_', 1)[0] if '_' in vuln.vulnerability else vuln.vulnerability
            key = (base_name, vuln.source, vuln.sink)
            if key not in grouped:
                grouped[key] = []
            grouped[key].append(vuln)
        
        # Format output
        output = []
        for (base_name, source, sink), vulns in grouped.items():
            # Collect flows in detection order, putting explicit first
            raw_flows = []
            for vuln in vulns:
                raw_flows.append((vuln.flow_type, [list(s) for s in vuln.sanitizers]))

            explicit = [f for f in raw_flows if f[0] == 'explicit']
            implicit_raw = [f for f in raw_flows if f[0] == 'implicit']

            # Prefer implicit flows whose sanitizers match those seen in
            # explicit flows for this source-sink pair, then keep the rest
            # in detection order. This preserves expected ordering where an
            # explicit sanitizer should appear before implicit/no-sanitizer flows.
            explicit_sans = set()
            for _, s_list in explicit:
                for s in s_list:
                    explicit_sans.add(tuple(s))

            implicit_matching = [f for f in implicit_raw if any(tuple(s) in explicit_sans for s in f[1])]
            implicit_nonmatching = [f for f in implicit_raw if not any(tuple(s) in explicit_sans for s in f[1])]
            implicit = implicit_matching + implicit_nonmatching

            flows = explicit + implicit
            
            output.append({
                "vulnerability": base_name,  # Will be renumbered later
                "source": list(source),
                "sink": list(sink),
                "flows": flows
            })
        
        # Sort by first occurrence of each pattern, then by detection order within pattern
        # Track original detection order
        detection_order = {id(vuln): i for i, vuln in enumerate(self.vulnerabilities)}
        
        # Find first occurrence of each pattern
        first_pattern_occurrence = {}
        for i, vuln in enumerate(self.vulnerabilities):
            pattern_base = vuln.vulnerability.rsplit('_', 1)[0] if '_' in vuln.vulnerability else vuln.vulnerability
            if pattern_base not in first_pattern_occurrence:
                first_pattern_occurrence[pattern_base] = i
        
        # For grouped items, use the earliest detection order from its constituent vulnerabilities
        def get_earliest_detection(item):
            base_name = item["vulnerability"]
            # Find matching vulnerabilities in original list
            min_order = float('inf')
            for vuln in self.vulnerabilities:
                vuln_base = vuln.vulnerability.rsplit('_', 1)[0] if '_' in vuln.vulnerability else vuln.vulnerability
                if vuln_base == base_name and vuln.source == tuple(item["source"]) and vuln.sink == tuple(item["sink"]):
                    min_order = min(min_order, detection_order.get(id(vuln), float('inf')))
            return min_order
        
        output.sort(key=lambda item: (
            first_pattern_occurrence.get(item["vulnerability"], 999),  # Primary: order of first pattern occurrence
            get_earliest_detection(item)  # Secondary: detection order within pattern
        ))
        
        # Renumber vulnerabilities after sorting to get consistent numbering
        vuln_counter = {}
        for item in output:
            base_name = item["vulnerability"]
            
            # Increment counter for this vulnerability type
            if base_name not in vuln_counter:
                vuln_counter[base_name] = 0
            vuln_counter[base_name] += 1
            
            # Update vulnerability name with new number
            item["vulnerability"] = f"{base_name}_{vuln_counter[base_name]}"
        
        return output
