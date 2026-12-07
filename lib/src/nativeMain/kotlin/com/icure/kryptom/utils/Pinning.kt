package com.icure.kryptom.utils

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.Pinned
import kotlinx.cinterop.pin

@OptIn(ExperimentalForeignApi::class)
inline fun  <A : Any, B : Any, T> usePinned(a: A, b: B, block: (Pinned<A>, Pinned<B>) -> T) : T {
	val pinnedA = a.pin()
	val pinnedB = b.pin()

	try {
		return block(pinnedA, pinnedB)
	} finally {
		pinnedA.unpin()
		pinnedB.unpin()
	}
}

@OptIn(ExperimentalForeignApi::class)
inline fun  <A : Any, B : Any, C : Any, T> usePinned(a: A, b: B, c: C, block: (Pinned<A>, Pinned<B>, Pinned<C>) -> T) : T {
	val pinnedA = a.pin()
	val pinnedB = b.pin()
	val pinnedC = c.pin()

	try {
		return block(pinnedA, pinnedB, pinnedC)
	} finally {
		pinnedA.unpin()
		pinnedB.unpin()
		pinnedC.unpin()
	}
}

@OptIn(ExperimentalForeignApi::class)
inline fun  <A : Any, B : Any, C : Any, D: Any, T> usePinned(a: A, b: B, c: C, d: D, block: (Pinned<A>, Pinned<B>, Pinned<C>, Pinned<D>) -> T) : T {
	val pinnedA = a.pin()
	val pinnedB = b.pin()
	val pinnedC = c.pin()
	val pinnedD = d.pin()

	try {
		return block(pinnedA, pinnedB, pinnedC, pinnedD)
	} finally {
		pinnedA.unpin()
		pinnedB.unpin()
		pinnedC.unpin()
		pinnedD.unpin()
	}
}