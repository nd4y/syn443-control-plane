package contract

// This private-hop metadata is not part of the retained JSON projection. A
// relay starts its monotonic clock before dispatch and must subtract the
// whole round trip once. It must never forward this header to a browser.
const ResultReadBudgetHeader = "X-SYN443-Route-Result-Budget"
const ResultReadBudgetPrefix = "v1:"
const MaxResultReadBudgetMs int64 = 5000
