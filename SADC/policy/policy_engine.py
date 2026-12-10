"""Offline SADC policy decision functions from the companion release.

Use with policy_config.json. This module does not execute Gateway admission.
"""



def condition_matches(condition, variables):
    kind = condition['kind']
    if kind == 'all':
        return all(condition_matches(item, variables) for item in condition['items'])
    if kind == 'any':
        return any(condition_matches(item, variables) for item in condition['items'])
    if kind == 'not':
        return not condition_matches(condition['item'], variables)
    if kind == 'always':
        return True
    value = variables[condition['field']]
    if kind == 'contains_any':
        return any(keyword in str(value) for keyword in condition['keywords'])
    if kind == 'numeric_equals':
        return str(value) != '' and float(value) == condition['value']
    if kind == 'equals':
        return value == condition['value']
    if kind == 'in':
        return value in condition['values']
    raise ValueError('Unknown condition kind: ' + kind)


def activate_claims(row, config):
    variables = dict(row)
    for key, field in config['ptfa_text_inputs'].items():
        variables[key] = row[field]
    variables['all_text'] = '|'.join(variables[key] for key in config['ptfa_join_order'])
    claims = {field: 0. for field in config['ptfa_weights']}

    def apply(rule):
        if condition_matches(rule['when'], variables):
            for assignment in rule['then']:
                target = assignment['target']
                claims[target] = max(claims[target], assignment['value'])
        else:
            for alternative in rule.get('else', []):
                apply(alternative)

    for rule in config['ptfa_activation_rules']:
        apply(rule)
    return claims


def numeric_component(row, spec, config):
    values = []
    if spec.get('severity'):
        values.append(config['severity_mapping'].get(row['collision_severity'], config['severity_default']))
    for field in spec.get('mapped_fields', []):
        values.append(config['level_numeric_mapping'].get(row[field], 0.))
    for flag in spec.get('flags', []):
        values.append(flag['score'] if float(row[flag['field']]) == flag['equals'] else 0.)
    return max(values)


def score_level(score, thresholds):
    return 'low' if score < thresholds['low'] else ('high' if score >= thresholds['high'] else 'medium')


def canonical_scope(scope, config):
    scope = str(scope).strip()
    if scope not in config['output_scope_aliases']:
        raise ValueError('Unknown output scope: ' + scope)
    return config['output_scope_aliases'][scope]


def apply_ordered_rules(rules, variables):
    result = rules['default']
    for rule in rules['ordered_assignments']:
        if condition_matches(rule['when'], variables):
            result = rule['level']
    return result


def full_policy(base, ptfa, scope, config):
    variables = dict(base=base, ptfa=ptfa, scope=canonical_scope(scope, config))
    return apply_ordered_rules(config['conditional_aggregation_rules'], variables)


def recompute_request(row, config):
    result = {'collision_index': row['collision_index']}
    for name, spec in config['sensitivity_components'].items():
        result[name] = numeric_component(row, spec, config)
    result['base_score_refined'] = sum(config['sensitivity_weights'][name] * result[name]
                                       for name in ['A', 'Iv', 'Ha', 'Rl_content'])
    base = score_level(result['base_score_refined'], config['sensitivity_thresholds'])
    triggered = any(condition_matches(item['when'], row) for item in config['high_sensitivity_override']['conditions'])
    result['base_high_floor_applied_refined'] = int(triggered)
    result['base_data_level_pred_refined'] = 'high' if triggered else base
    result.update(activate_claims(row, config))
    result['PTFa_final'] = min(1., sum(config['ptfa_weights'][key] * result[key] for key in config['ptfa_weights']))
    result['PTFa_level_final'] = score_level(result['PTFa_final'], config['ptfa_thresholds'])
    result['required_auth_level_final'] = full_policy(result['base_data_level_pred_refined'],
        result['PTFa_level_final'], row['output_scope'], config)
    result['proof_mode_final'] = config['level_to_proof_mode'][result['required_auth_level_final']]
    return result
