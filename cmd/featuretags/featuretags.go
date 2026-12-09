// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The featuretags command helps other build tools select Tailscale's Go build
// tags to use.
package main

import (
	"flag"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"

	"tailscale.com/feature/featuretags"
	"tailscale.com/util/set"
)

var (
	min    = flag.Bool("min", false, "remove all features not mentioned in --add")
	remove = flag.String("remove", "", "a comma-separated list of features to remove from the build. (without the 'ts_omit_' prefix)")
	add    = flag.String("add", "", "a comma-separated list of features or tags to add, if --min is used.")
	list   = flag.Bool("list", false, "if true, list all known features and what they do")

	extraSmall = flag.Bool("extra-small", false, "shorthand for build_dist.sh --extra-small's tags: --min --add="+joinFeatures(featuretags.ExtraSmall))
	tsnet      = flag.Bool("tsnet", false, "keep the features tsnet requires ("+joinFeatures(featuretags.TSNetMin)+"): with --min, add them; with --remove, refuse to remove them")
)

func joinFeatures(fts []featuretags.FeatureTag) string {
	var ss []string
	for _, ft := range fts {
		ss = append(ss, string(ft))
	}
	return strings.Join(ss, ",")
}

func main() {
	flag.Parse()

	if *extraSmall {
		if *min || *add != "" {
			log.Fatalf("--extra-small can't be combined with --min or --add")
		}
		*min = true
		*add = joinFeatures(featuretags.ExtraSmall)
	}

	features := featuretags.Features

	if *list {
		for _, f := range slices.Sorted(maps.Keys(features)) {
			fmt.Printf("%20s: %s\n", f, features[f].Desc)
		}
		return
	}

	var keep []featuretags.FeatureTag
	if *tsnet {
		keep = append(keep, featuretags.TSNetMin...)
	}
	for t := range strings.SplitSeq(*add, ",") {
		if t != "" {
			keep = append(keep, featuretags.FeatureTag(t))
		}
	}
	var tags []string
	if *min {
		tags = featuretags.MinTags(keep...)
	} else {
		keeps := func(want featuretags.FeatureTag) bool {
			return slices.ContainsFunc(keep, func(ft featuretags.FeatureTag) bool {
				return featuretags.Requires(ft).Contains(want)
			})
		}
		if keeps(featuretags.CLI) {
			tags = append(tags, "ts_include_cli")
		}
		if keeps(featuretags.TSVNIC) {
			tags = append(tags, "ts_include_tsvnic")
		}
	}
	removeSet := set.Set[featuretags.FeatureTag]{}
	for v := range strings.SplitSeq(*remove, ",") {
		if v == "" {
			continue
		}
		f := featuretags.FeatureTag(v)
		if _, ok := features[f]; !ok {
			log.Fatalf("unknown feature %q in --remove", f)
		}
		removeSet.Add(f)
	}
	for ft := range removeSet {
		if *tsnet && slices.ContainsFunc(featuretags.TSNetMin, func(need featuretags.FeatureTag) bool {
			return featuretags.Requires(need).Contains(ft)
		}) {
			log.Fatalf("cannot remove %q with --tsnet; tsnet requires it", ft)
		}
		set := featuretags.RequiredBy(ft)
		for dependent := range set {
			if !removeSet.Contains(dependent) {
				log.Fatalf("cannot remove %q without also removing %q, which depends on it", ft, dependent)
			}
		}
		tags = append(tags, ft.OmitTag())
	}
	slices.Sort(tags)
	tags = slices.Compact(tags)
	if len(tags) != 0 {
		fmt.Println(strings.Join(tags, ","))
	}
}
