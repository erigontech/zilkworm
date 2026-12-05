// SPDX-License-Identifier: Apache-2.0
#include "range_plan.hpp"

#include <algorithm>

namespace zilk::rollup {

RangePlan range_fold_plan(size_t size) {
    std::vector<RangeSpan> spans(size);
    for (size_t i = 0; i < size; ++i) spans[i] = {i, i};
    return range_fold_plan(spans);
}

RangePlan range_fold_plan(const std::vector<RangeSpan>& spans, bool complete) {
    RangePlan p;
    const size_t size = spans.size();
    p.size = size;
    if (size == 0) {
        p.root = RangePlanNode::kNone;
        return p;
    }
    auto fold = [&](size_t a, size_t b) {
        RangePlanNode n;
        n.left = a;
        n.right = b;
        n.lo = p.nodes[a].lo;
        n.hi = p.nodes[b].hi;
        n.level = std::max(p.nodes[a].level, p.nodes[b].level) + 1;
        p.nodes.push_back(n);
        return p.nodes.size() - 1;
    };
    for (size_t i = 0; i < size; ++i) p.nodes.push_back({RangePlanNode::kNone, RangePlanNode::kNone, spans[i].lo, spans[i].hi, 0});
    std::vector<size_t> stack;
    for (size_t i = 0; i < size; ++i) {
        stack.push_back(i);
        while (stack.size() >= 2 && p.nodes[stack[stack.size() - 1]].level == p.nodes[stack[stack.size() - 2]].level) {
            const size_t b = stack.back();
            stack.pop_back();
            const size_t a = stack.back();
            stack.back() = fold(a, b);
        }
    }
    if (!complete) {
        p.root = RangePlanNode::kNone;
        return p;
    }
    size_t acc = stack.front();
    for (size_t k = 1; k < stack.size(); ++k) acc = fold(acc, stack[k]);
    p.root = acc;
    return p;
}

std::string fold_order(const RangePlan& plan) {
    std::string s;
    for (size_t i = plan.size; i < plan.nodes.size(); ++i) {
        if (!s.empty()) s += ",";
        s += std::to_string(plan.nodes[i].lo) + "-" + std::to_string(plan.nodes[i].hi);
    }
    return s;
}

}  // namespace zilk::rollup
